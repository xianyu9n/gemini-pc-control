"""Issue #2 acceptance tests: zero-downtime hot reload (proxy + blue-green worker + lease persistence)."""

from __future__ import annotations

import asyncio
import json
import os
import sys
import threading
import time
from pathlib import Path
from typing import Any

import httpx
import pytest

from src.config import Settings, StateStore
from src.hot_reload import SourceWatcher, SupervisorRuntime
from src.main_server import AdminBootstrapStore
from src.oauth.store import OAuthStore
from src.security.approval import ApprovalQueue
from src.tunnel.base import TunnelController, TunnelProvider, TunnelState


class _FakeTunnel(TunnelProvider):
    name = "fake"

    async def start(self) -> TunnelState:
        return self._set("online", "fake tunnel online")

    async def stop(self) -> TunnelState:
        return self._set("offline", "fake tunnel offline")


def _mint_oauth_token(settings: Settings) -> str:
    store = OAuthStore(
        settings.data_dir / "oauth_store.json",
        settings.signing_secret,
        settings.public_base_url,
        replay_grace_seconds=settings.replay_grace_seconds,
    )
    code = store.issue_authorization_code(
        "pytest-hot-reload",
        ["mcp"],
        "chal",
        settings.public_base_url + "/cb",
        True,
        settings.resource_url,
        subject="owner",
    )
    loaded = store.load_authorization_code("pytest-hot-reload", code)
    tokens = store.exchange_authorization_code(loaded)
    return tokens.access_token


async def _mcp_call(
    client: httpx.AsyncClient,
    token: str,
    method: str,
    params: dict[str, Any] | None = None,
) -> dict[str, Any]:
    response = await client.post(
        "/mcp",
        headers={
            "Authorization": "Bearer " + token,
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
            "MCP-Protocol-Version": "2025-06-18",
        },
        json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}},
    )
    assert response.status_code == 200, f"unexpected {response.status_code}: {response.text[:300]}"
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
# 1. ScopedLease persistence in state.json
# ---------------------------------------------------------------------------
async def test_scoped_lease_persists_across_reload_and_clears_on_shutdown(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    state_path = tmp_path / "data" / "state.json"
    store1 = StateStore.create(state_path, [str(ws)])
    q1 = ApprovalQueue(state_store=store1)
    lease = q1.grant_scoped_lease(
        minutes=15,
        workspaces=[str(ws)],
        capabilities={"workspace_write", "dev_commands"},
        command_prefixes={"pytest"},
        idle_timeout_sec=300.0,
        client_id="client-reload",
        summary="热更新持久租约测试",
    )

    # state.json must contain the serialized lease
    raw = json.loads(state_path.read_text(encoding="utf-8"))
    assert len(raw["scoped_leases"]) == 1
    assert raw["scoped_leases"][0]["lease_id"] == lease.lease_id

    # Graceful reload drain preserves persisted leases
    await q1.aclose(reason="reload")

    store2 = StateStore.create(state_path)
    q2 = ApprovalQueue(state_store=store2)
    restored = q2.list_leases()
    assert len(restored) == 1
    assert restored[0]["lease_id"] == lease.lease_id
    assert q2.match_lease("write_file", {"path": str(ws / "a.txt")}, client_id="client-reload") is not None
    assert q2.match_lease("run_bash", {"command": "pytest -q", "cwd": str(ws)}, client_id="client-reload") is not None

    # Full shutdown clears persisted leases
    await q2.aclose(reason="shutdown")
    store3 = StateStore.create(state_path)
    assert ApprovalQueue(state_store=store3).list_leases() == []

    # Expired leases on disk are pruned on load
    expired_dict = lease.to_dict()
    expired_dict["expires_at"] = time.time() - 10.0
    store3.set_leases([expired_dict])
    q4 = ApprovalQueue(state_store=StateStore.create(state_path))
    assert q4.list_leases() == []


# ---------------------------------------------------------------------------
# 2. Blue-green reload: zero 502, OAuth / admin_token / ScopedLease preserved
# ---------------------------------------------------------------------------
async def test_blue_green_reload_zero_502_and_preserves_state(settings: Settings, store: StateStore) -> None:
    store.set(approval_mode="auto")

    # Pre-seed an active ScopedLease and an OAuth token before starting supervisor
    seed_queue = ApprovalQueue(state_store=store)
    lease = seed_queue.grant_scoped_lease(
        minutes=20,
        workspaces=settings.default_workspaces,
        capabilities={"workspace_write"},
        summary="跨重载保留测试",
    )
    token = _mint_oauth_token(settings)
    tunnel = TunnelController(_FakeTunnel(settings), store)
    await tunnel.start()

    bootstrap_store = AdminBootstrapStore()
    bootstrap_code = bootstrap_store.issue()
    supervisor = SupervisorRuntime(
        settings,
        store,
        tunnel,
        bootstrap_store=bootstrap_store,
        startup_timeout=25.0,
        drain_timeout=8.0,
    )
    await supervisor.start()

    pub_client = httpx.AsyncClient(base_url=f"http://127.0.0.1:{settings.public_port}", timeout=20.0, trust_env=False)
    adm_client = httpx.AsyncClient(base_url=f"http://127.0.0.1:{settings.admin_port}", timeout=20.0, trust_env=False)
    try:
        # 1. Unauthenticated /ui must not mint admin_token; authenticate via single-use bootstrap code
        anon_ui = await adm_client.get("/ui")
        assert anon_ui.status_code == 401
        assert "admin_token" not in adm_client.cookies

        boot_resp = await adm_client.get(f"/ui/bootstrap?code={bootstrap_code}", follow_redirects=False)
        assert boot_resp.status_code == 303
        assert boot_resp.headers["location"] == "/ui"
        assert boot_resp.headers["cache-control"] == "no-store"
        assert boot_resp.headers["referrer-policy"] == "no-referrer"
        assert "admin_token" in adm_client.cookies

        ui_resp = await adm_client.get("/ui")
        assert ui_resp.status_code == 200
        assert "set-cookie" not in ui_resp.headers

        # Bootstrap code is single-use and cannot be replayed
        async with httpx.AsyncClient(
            base_url=f"http://127.0.0.1:{settings.admin_port}", timeout=10.0, trust_env=False
        ) as replay_client:
            replay_resp = await replay_client.get(f"/ui/bootstrap?code={bootstrap_code}", follow_redirects=False)
            assert replay_resp.status_code == 401
            assert "admin_token" not in replay_client.cookies

        ping1 = (await adm_client.get("/api/ping")).json()
        pid1 = ping1["pid"]
        assert ping1["tunnel"] == "online"

        # Verify lease and OAuth token work on gen-1
        leases1 = (await adm_client.get("/api/leases")).json()["leases"]
        assert any(item["lease_id"] == lease.lease_id for item in leases1)
        tools1 = await _mcp_call(pub_client, token, "tools/list")
        assert len(tools1["tools"]) >= 16

        # 2. Fire continuous /health traffic while triggering blue-green reload
        stop_traffic = asyncio.Event()
        traffic_statuses: list[int] = []

        async def _traffic_loop() -> None:
            while not stop_traffic.is_set():
                r = await pub_client.get("/health")
                traffic_statuses.append(r.status_code)
                await asyncio.sleep(0.05)

        traffic_task = asyncio.create_task(_traffic_loop())
        try:
            reload_resp = await adm_client.post("/api/reload", json={})
            assert reload_resp.status_code == 200, reload_resp.text
            reload_data = reload_resp.json()
            assert reload_data["ok"] is True
            assert reload_data["generation"] == 2
            assert reload_data["pid"] != pid1
            assert reload_data["previous_pid"] == pid1
        finally:
            stop_traffic.set()
            await traffic_task

        assert traffic_statuses and all(code == 200 for code in traffic_statuses), f"saw non-200: {traffic_statuses}"

        # 3. Verify same cookie, same OAuth token, same ScopedLease, and live tunnel on gen-2
        state_resp = await adm_client.get("/api/state")
        assert state_resp.status_code == 200
        ping2 = (await adm_client.get("/api/ping")).json()
        assert ping2["pid"] == reload_data["pid"]
        assert ping2["tunnel"] == "online"

        leases2 = (await adm_client.get("/api/leases")).json()["leases"]
        assert any(item["lease_id"] == lease.lease_id for item in leases2)

        tools2 = await _mcp_call(pub_client, token, "tools/list")
        assert len(tools2["tools"]) >= 16
        assert store.tunnel_status == "online"
    finally:
        await pub_client.aclose()
        await adm_client.aclose()
        await tunnel.stop()
        await supervisor.shutdown()


# ---------------------------------------------------------------------------
# 3. Failure rollback: broken new Worker keeps old Worker online
# ---------------------------------------------------------------------------
async def test_reload_failure_rolls_back_and_keeps_old_worker_online(settings: Settings, store: StateStore) -> None:
    tunnel = TunnelController(_FakeTunnel(settings), store)

    supervisor = SupervisorRuntime(settings, store, tunnel, startup_timeout=15.0, drain_timeout=5.0)
    await supervisor.start()

    pub_client = httpx.AsyncClient(base_url=f"http://127.0.0.1:{settings.public_port}", timeout=15.0, trust_env=False)
    adm_client = httpx.AsyncClient(
        base_url=f"http://127.0.0.1:{settings.admin_port}",
        headers={"X-Admin-Token": settings.admin_token_value},
        timeout=15.0,
        trust_env=False,
    )
    try:
        old_pid = (await adm_client.get("/api/ping")).json()["pid"]

        # Inject a broken worker command (simulating syntax error on reload)
        supervisor._worker_cmd_builder = lambda _ready: [
            sys.executable,
            "-c",
            "import sys; sys.stderr.write('SyntaxError: simulated broken reload\\n'); sys.exit(1)",
        ]

        bad = await adm_client.post("/api/reload", json={})
        assert bad.status_code == 502
        payload = bad.json()
        assert payload["ok"] is False
        assert payload["rolled_back"] is True
        assert "SyntaxError" in payload["error"]

        # Old worker must still serve requests with the same PID
        assert (await pub_client.get("/health")).status_code == 200
        assert (await adm_client.get("/api/ping")).json()["pid"] == old_pid
    finally:
        await pub_client.aclose()
        await adm_client.aclose()
        await supervisor.shutdown()


# ---------------------------------------------------------------------------
# 4. In-flight task guard + force override + schema change notification
# ---------------------------------------------------------------------------
async def test_reload_blocks_with_active_task_and_notifies_schema_change(
    settings: Settings, store: StateStore
) -> None:
    store.set(approval_mode="auto")
    token = _mint_oauth_token(settings)
    tunnel = TunnelController(_FakeTunnel(settings), store)

    supervisor = SupervisorRuntime(settings, store, tunnel, startup_timeout=25.0, drain_timeout=8.0)
    await supervisor.start()

    pub_client = httpx.AsyncClient(base_url=f"http://127.0.0.1:{settings.public_port}", timeout=20.0, trust_env=False)
    adm_client = httpx.AsyncClient(
        base_url=f"http://127.0.0.1:{settings.admin_port}",
        headers={"X-Admin-Token": settings.admin_token_value},
        timeout=20.0,
        trust_env=False,
    )
    try:
        # Start a running background task on gen-1
        started = await _mcp_call(
            pub_client,
            token,
            "tools/call",
            {"name": "start_background_task", "arguments": {"command": "sleep 30"}},
        )
        assert started["isError"] is False

        # Non-forced reload must be blocked (409)
        blocked = await adm_client.post("/api/reload", json={"force": False})
        assert blocked.status_code == 409
        bdata = blocked.json()
        assert bdata["ok"] is False
        assert bdata["blocked"] is True
        assert bdata["active_tasks"] >= 1
        assert bdata.get("at")
        status_blocked = (await adm_client.get("/api/reload/status")).json()
        assert status_blocked["last_reload"]["at"] == bdata["at"]

        # Simulate schema hash drift between gen-1 and gen-2, then force reload
        assert supervisor.active_worker is not None
        supervisor.active_worker.tools_schema_hash = "previous-schema-hash"

        forced = await adm_client.post("/api/reload", json={"force": True})
        assert forced.status_code == 200
        fdata = forced.json()
        assert fdata["ok"] is True
        assert fdata["generation"] == 2
        assert fdata["schema_changed"] is True
        assert fdata.get("at")
        status_forced = (await adm_client.get("/api/reload/status")).json()
        assert status_forced["last_reload"]["at"] == fdata["at"]

        # Audit log on gen-2 should record mcp_tools_list_changed
        audit = (await adm_client.get("/api/audit?limit=20")).json()["entries"]
        assert any(entry.get("event") == "mcp_tools_list_changed" for entry in audit)
    finally:
        await pub_client.aclose()
        await adm_client.aclose()
        await supervisor.shutdown()


async def test_drain_pipe_forwards_worker_logs_without_access_duplicates(caplog: Any) -> None:
    import logging
    from collections import deque

    from src.hot_reload import _drain_pipe

    reader = asyncio.StreamReader()
    lines = [
        b"22:59:19 INFO src.oauth.store: refresh token rotated (fam edc81ef9)\n",
        b"22:59:21 INFO src.server: [public] POST /mcp -> 401 (1.9ms) 108.177.69.70\n",
        b"22:59:21 WARNING src.oauth.middleware: rejected /mcp (401): reason=expired\n",
        b"22:59:22 ERROR asyncio: boom\n",
        b"Traceback (most recent call last):\n",
        b"  File \"x.py\", line 1, in <module>\n",
    ]
    for raw in lines:
        reader.feed_data(raw)
    reader.feed_eof()

    sink: deque[str] = deque(maxlen=20)
    caplog.set_level(logging.DEBUG, logger="src.hot_reload")
    await _drain_pipe(reader, sink, "worker-g1-err")

    assert len(sink) == len(lines)
    by_msg = [(r.levelno, r.getMessage()) for r in caplog.records if r.name == "src.hot_reload"]
    assert any(lvl == logging.INFO and "src.oauth.store: refresh token rotated" in msg for lvl, msg in by_msg)
    assert any(lvl == logging.DEBUG and "[public] POST /mcp -> 401" in msg for lvl, msg in by_msg)
    assert not any(lvl >= logging.INFO and "[public] POST /mcp -> 401" in msg for lvl, msg in by_msg)
    assert any(lvl == logging.WARNING and "src.oauth.middleware: rejected /mcp (401)" in msg for lvl, msg in by_msg)
    assert any(lvl == logging.ERROR and "Traceback (most recent call last):" in msg for lvl, msg in by_msg)
    assert any(lvl == logging.ERROR and 'File "x.py"' in msg for lvl, msg in by_msg)


async def test_reverse_proxy_keepalive_expiry_outlives_poll_intervals() -> None:
    from src.hot_reload import AsyncReverseProxy

    proxy = AsyncReverseProxy(lambda: None)
    try:
        pool = getattr(proxy._client._transport, "_pool", None)
        assert pool is not None
        keepalive_expiry = getattr(pool, "_keepalive_expiry", None)
        assert isinstance(keepalive_expiry, (int, float))
        assert keepalive_expiry == 30.0
        assert keepalive_expiry > 15.0
    finally:
        await proxy.aclose()


# ---------------------------------------------------------------------------
# 5. SourceWatcher: pruned os.scandir traversal & off-loop snapshotting
# ---------------------------------------------------------------------------
def test_source_watcher_snapshot_prunes_ignored_dirs_and_matches_watched_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "src"
    (root / "pkg").mkdir(parents=True)
    (root / "static").mkdir(parents=True)
    for ignored in ("__pycache__", ".git", "node_modules"):
        (root / ignored / "nested").mkdir(parents=True)
        (root / ignored / "nested" / "ignored.py").write_text("x = 1\n", encoding="utf-8")

    watched_files = [
        root / "app.py",
        root / "pkg" / "mod.PY",
        root / "static" / "index.html",
        root / "static" / "style.css",
        root / "static" / "app.js",
    ]
    for path in watched_files:
        path.write_text("ok\n", encoding="utf-8")

    (root / "README.md").write_text("ignore\n", encoding="utf-8")
    (root / "pkg" / "data.json").write_text("{}\n", encoding="utf-8")

    # Symlink loop to parent must not be descended into.
    symlink_loop = root / "pkg" / "loop_dir"
    try:
        symlink_loop.symlink_to(root, target_is_directory=True)
    except OSError:
        pass

    scanned_dirs: list[str] = []
    real_scandir = os.scandir

    def _recording_scandir(path: Any = ".") -> Any:
        scanned_dirs.append(os.fspath(path))
        return real_scandir(path)

    monkeypatch.setattr(os, "scandir", _recording_scandir)

    watcher = SourceWatcher(root, lambda: None)
    snap = watcher._snapshot()

    expected = {str(p): p.stat().st_mtime_ns for p in watched_files}
    assert snap == expected
    assert not any(
        Path(d).name in {"__pycache__", ".git", "node_modules", "loop_dir"} for d in scanned_dirs
    ), f"should not descend into ignored/symlink dirs: {scanned_dirs}"


def test_source_watcher_snapshot_handles_missing_root_and_transient_oserror(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    missing = tmp_path / "does-not-exist"
    assert SourceWatcher(missing, lambda: None)._snapshot() == {}

    root = tmp_path / "src"
    root.mkdir()
    good = root / "good.py"
    flaky = root / "flaky.py"
    bad_dir = root / "unreadable"
    bad_dir.mkdir()
    good.write_text("ok = True\n", encoding="utf-8")
    flaky.write_text("transient = True\n", encoding="utf-8")

    real_scandir = os.scandir

    class _FlakyEntry:
        def __init__(self, inner: os.DirEntry[str]) -> None:
            self._inner = inner
            self.name = inner.name
            self.path = inner.path

        def is_dir(self, *, follow_symlinks: bool = True) -> bool:
            return self._inner.is_dir(follow_symlinks=follow_symlinks)

        def stat(self, *, follow_symlinks: bool = True) -> os.stat_result:
            if self.name == "flaky.py":
                raise FileNotFoundError("vanished during scan")
            return self._inner.stat(follow_symlinks=follow_symlinks)

    class _WrappedScandir:
        def __init__(self, inner: Any) -> None:
            self._inner = inner

        def __enter__(self) -> list[_FlakyEntry]:
            return [_FlakyEntry(e) for e in self._inner.__enter__()]

        def __exit__(self, *args: Any) -> Any:
            return self._inner.__exit__(*args)

    def _patched_scandir(path: Any = ".") -> Any:
        if os.fspath(path) == os.fspath(bad_dir):
            raise PermissionError("access denied")
        return _WrappedScandir(real_scandir(path))

    monkeypatch.setattr(os, "scandir", _patched_scandir)

    snap = SourceWatcher(root, lambda: None)._snapshot()
    assert snap == {str(good): good.stat().st_mtime_ns}


async def test_source_watcher_offloads_snapshots_and_debounces_changes(tmp_path: Path) -> None:
    root = tmp_path / "src"
    root.mkdir()
    target = root / "module.py"
    target.write_text("v = 1\n", encoding="utf-8")

    loop_thread_id = threading.get_ident()
    snapshot_threads: list[int] = []
    change_events: list[float] = []
    change_triggered = asyncio.Event()

    async def _on_change() -> None:
        change_events.append(time.monotonic())
        change_triggered.set()

    watcher = SourceWatcher(root, _on_change, poll_interval=0.05, debounce_seconds=0.08)
    real_snapshot = watcher._snapshot

    def _slow_snapshot() -> dict[str, int]:
        snapshot_threads.append(threading.get_ident())
        time.sleep(0.08)
        return real_snapshot()

    watcher._snapshot = _slow_snapshot  # type: ignore[method-assign]

    max_lag = 0.0
    ticks = 0
    stop_probe = asyncio.Event()

    async def _lag_probe() -> None:
        nonlocal max_lag, ticks
        expected = time.monotonic() + 0.01
        while not stop_probe.is_set():
            await asyncio.sleep(0.01)
            now = time.monotonic()
            lag = now - expected
            if lag > max_lag:
                max_lag = lag
            ticks += 1
            expected = now + 0.01

    probe_task = asyncio.create_task(_lag_probe())
    watcher.start()
    try:
        # Wait for baseline snapshot + at least one poll cycle.
        deadline = time.monotonic() + 2.0
        while len(snapshot_threads) < 2 and time.monotonic() < deadline:
            await asyncio.sleep(0.02)
        assert len(snapshot_threads) >= 2
        assert all(tid != loop_thread_id for tid in snapshot_threads)

        # Edit watched file with a distinct mtime_ns to trigger debounced reload.
        edit_time = time.monotonic()
        target.write_text("v = 2\n", encoding="utf-8")
        st = target.stat()
        os.utime(target, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000_000))

        await asyncio.wait_for(change_triggered.wait(), timeout=2.0)
        assert len(change_events) == 1
        assert (change_events[0] - edit_time) >= 0.07
    finally:
        stop_probe.set()
        await probe_task
        await watcher.stop()

    assert ticks >= 5
    # Each _slow_snapshot() sleeps 80 ms; if it ran on the event loop, max_lag would be >= 70 ms.
    assert max_lag < 0.05, f"event loop blocked by SourceWatcher: max_lag={max_lag * 1000:.2f}ms"


async def test_source_watcher_stop_cancels_inflight_snapshot_cleanly(tmp_path: Path) -> None:
    root = tmp_path / "src"
    root.mkdir()
    started = threading.Event()
    release = threading.Event()
    called = False

    def _on_change() -> None:
        nonlocal called
        called = True

    watcher = SourceWatcher(root, _on_change, poll_interval=0.02, debounce_seconds=0.02)

    def _blocking_snapshot() -> dict[str, int]:
        started.set()
        release.wait(timeout=2.0)
        return {}

    watcher._snapshot = _blocking_snapshot  # type: ignore[method-assign]
    watcher.start()
    try:
        assert await asyncio.to_thread(started.wait, 2.0)
        t0 = time.monotonic()
        await asyncio.wait_for(watcher.stop(), timeout=1.0)
        elapsed = time.monotonic() - t0
        assert elapsed < 0.5
        assert watcher._task is None
        assert not called
    finally:
        release.set()


# ---------------------------------------------------------------------------
# 6. Batched /api/dashboard supervisor enrichment, auth, and error passthrough
# ---------------------------------------------------------------------------
async def test_supervisor_dashboard_snapshot_enrichment_and_auth(settings: Settings, store: StateStore) -> None:
    tunnel = TunnelController(_FakeTunnel(settings), store)
    await tunnel.start()
    bootstrap_store = AdminBootstrapStore()
    bootstrap_code = bootstrap_store.issue()

    supervisor = SupervisorRuntime(
        settings,
        store,
        tunnel,
        bootstrap_store=bootstrap_store,
        startup_timeout=25.0,
        drain_timeout=8.0,
    )
    await supervisor.start()

    adm_client = httpx.AsyncClient(base_url=f"http://127.0.0.1:{settings.admin_port}", timeout=20.0, trust_env=False)
    try:
        # Unauthenticated requests must be rejected by AdminHostGuard.
        unauth = await adm_client.get("/api/dashboard?mode=boot")
        assert unauth.status_code == 401

        bad_token = await adm_client.get("/api/dashboard?mode=boot", headers={"X-Admin-Token": "wrong-token"})
        assert bad_token.status_code == 401

        # Authenticate via bootstrap cookie (no X-Admin-Token header) to verify cookie forwarding.
        boot_exchange = await adm_client.get(f"/ui/bootstrap?code={bootstrap_code}", follow_redirects=False)
        assert boot_exchange.status_code == 303
        assert "admin_token" in adm_client.cookies

        boot_resp = await adm_client.get("/api/dashboard?mode=boot")
        assert boot_resp.status_code == 200
        assert boot_resp.headers["cache-control"] == "no-store"
        boot_data = boot_resp.json()
        assert boot_data["mode"] == "boot"
        assert boot_data["tunnel"]["provider"] == "fake"
        assert boot_data["tunnel"]["status"] == "online"
        assert boot_data["reload"]["mode"] == "supervisor"
        assert boot_data["reload"]["generation"] == 1
        assert boot_data["reload"]["worker"]["pid"] == supervisor.active_worker.pid  # type: ignore[union-attr]
        assert boot_data["state"]["config"]["mcp_url"] == settings.mcp_url
        assert isinstance(boot_data["tasks"]["tasks"], list)
        assert isinstance(boot_data["leases"]["leases"], list)
        assert isinstance(boot_data["undo"]["entries"], list)
        assert isinstance(boot_data["audit"]["entries"], list)
        assert "session" in boot_data["audit_stats"]

        # Cold cache resume: supervisor enriches reload without blocking on telemetry.
        resume_cold_resp = await adm_client.get("/api/dashboard?mode=resume")
        assert resume_cold_resp.status_code == 200
        assert resume_cold_resp.headers["cache-control"] == "no-store"
        resume_cold = resume_cold_resp.json()
        assert resume_cold["mode"] == "resume"
        assert "state" not in resume_cold
        assert "tunnel" not in resume_cold
        assert "audit" not in resume_cold
        assert resume_cold["reload"]["mode"] == "supervisor"
        assert resume_cold["system"] is None
        assert resume_cold["system_pending"] is True

        # Explicit include_system=1 on cold resume collects telemetry inline and warms the worker cache.
        resume_forced_resp = await adm_client.get("/api/dashboard?mode=resume&include_system=1")
        assert resume_forced_resp.status_code == 200
        assert resume_forced_resp.headers["cache-control"] == "no-store"
        resume_forced = resume_forced_resp.json()
        assert resume_forced["mode"] == "resume"
        assert resume_forced["reload"]["mode"] == "supervisor"
        assert resume_forced["system"] is not None
        assert "policy" not in resume_forced["system"]
        assert resume_forced["system_pending"] is False

        # Warm cache resume returns cached telemetry inline with system_pending=False.
        resume_warm_resp = await adm_client.get("/api/dashboard?mode=resume")
        assert resume_warm_resp.status_code == 200
        assert resume_warm_resp.headers["cache-control"] == "no-store"
        resume_warm = resume_warm_resp.json()
        assert resume_warm["mode"] == "resume"
        assert "state" not in resume_warm
        assert "tunnel" not in resume_warm
        assert "audit" not in resume_warm
        assert resume_warm["reload"]["mode"] == "supervisor"
        assert resume_warm["system"] is not None
        assert "policy" not in resume_warm["system"]
        assert resume_warm["system_pending"] is False
    finally:
        await adm_client.aclose()
        await tunnel.stop()
        await supervisor.shutdown()


async def test_supervisor_dashboard_returns_worker_non_200_verbatim(settings: Settings, store: StateStore) -> None:
    tunnel = TunnelController(_FakeTunnel(settings), store)
    supervisor = SupervisorRuntime(settings, store, tunnel)

    class _FakeProxy:
        def __init__(self) -> None:
            self.seen_headers: list[tuple[bytes, bytes]] = []

        async def fetch_buffered(
            self,
            method: str,
            target_suffix: str,
            headers: list[tuple[bytes, bytes]],
            content: bytes | None = None,
        ) -> tuple[httpx.Response, None]:
            self.seen_headers = list(headers)
            return (
                httpx.Response(
                    403,
                    headers={"content-type": "application/json"},
                    content=b'{"detail":"worker rejected"}',
                ),
                None,
            )

    proxy = _FakeProxy()
    sent: list[dict[str, Any]] = []

    async def _receive() -> dict[str, Any]:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def _send(msg: dict[str, Any]) -> None:
        sent.append(msg)

    scope = {
        "type": "http",
        "method": "GET",
        "path": "/api/dashboard",
        "query_string": b"mode=boot",
        "headers": [(b"host", b"127.0.0.1:18766"), (b"cookie", b"admin_token=caller-cookie")],
    }
    await supervisor._handle_dashboard(proxy, scope, _receive, _send)  # type: ignore[arg-type]

    # Must forward original caller headers verbatim without injecting supervisor credentials.
    assert (b"cookie", b"admin_token=caller-cookie") in proxy.seen_headers
    assert not any(k.lower() == b"x-admin-token" for k, _ in proxy.seen_headers)

    start = sent[0]
    body = sent[1]
    assert start["status"] == 403
    header_map = {k.lower(): v for k, v in start["headers"]}
    assert header_map[b"cache-control"] == b"no-store"
    assert body["body"] == b'{"detail":"worker rejected"}'
