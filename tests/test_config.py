"""Configuration, secret bootstrap and StateStore persistence."""

from __future__ import annotations

import asyncio
import json
import os
import threading
import time
from pathlib import Path

import pytest
from pydantic import SecretStr, ValidationError

from src.config import (
    TOOL_NAMES,
    RuntimeState,
    Settings,
    StateStore,
    default_tool_switches,
    ensure_env_file,
    split_workspaces,
)


def test_settings_rejects_public_http(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        Settings(
            public_base_url="http://example.com",
            owner_approval_password=SecretStr("x" * 12),
            oauth_signing_secret=SecretStr("y" * 64),
            default_workspaces=[str(tmp_path)],
            data_dir=tmp_path / "data",
            log_dir=tmp_path / "logs",
        )


def test_settings_rejects_identical_ports(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        Settings(
            public_base_url="http://127.0.0.1:18765",
            public_port=18765,
            admin_port=18765,
            owner_approval_password=SecretStr("x" * 12),
            oauth_signing_secret=SecretStr("y" * 64),
            default_workspaces=[str(tmp_path)],
            data_dir=tmp_path / "data",
            log_dir=tmp_path / "logs",
        )


def test_settings_derived_urls(tmp_path: Path) -> None:
    settings = Settings(
        public_base_url="https://pc.example-tailnet.ts.net/",
        owner_approval_password=SecretStr("x" * 12),
        oauth_signing_secret=SecretStr("y" * 64),
        default_workspaces=[str(tmp_path)],
        data_dir=tmp_path / "data",
        log_dir=tmp_path / "logs",
    )
    assert settings.public_base_url == "https://pc.example-tailnet.ts.net"
    assert settings.issuer_url == "https://pc.example-tailnet.ts.net"
    assert settings.mcp_url == "https://pc.example-tailnet.ts.net/mcp"
    assert settings.protected_resource_url == "https://pc.example-tailnet.ts.net/.well-known/oauth-protected-resource"
    assert settings.is_https() is True


def test_split_workspaces_dedupes_and_expands(tmp_path: Path) -> None:
    first = tmp_path / "a"
    second = tmp_path / "b"
    values = split_workspaces(str(first) + ";" + str(second) + ";" + str(first) + ";")
    assert values == [str(first.resolve()), str(second.resolve())]


def test_ensure_env_file_fills_secrets(tmp_path: Path) -> None:
    template = tmp_path / "template.env"
    template.write_text(
        "PUBLIC_BASE_URL=https://pc.example-tailnet.ts.net\n"
        "OWNER_APPROVAL_PASSWORD=change-me-to-strong-password\n"
        "OAUTH_SIGNING_SECRET=replace-with-64-hex-chars\n"
        "DEFAULT_WORKSPACES=C:\\Users\\YourName\\Workspace\n",
        encoding="utf-8",
    )
    env_path = tmp_path / ".env"
    created = ensure_env_file(env_path, template)
    assert created is True
    text = env_path.read_text(encoding="utf-8")
    assert "change-me-to-strong-password" not in text
    assert "replace-with-64-hex-chars" not in text
    assert "YourName" not in text
    values = dict(
        line.split("=", 1) for line in text.splitlines() if line and not line.startswith("#")
    )
    assert len(values["OAUTH_SIGNING_SECRET"]) == 64
    assert len(values["OWNER_APPROVAL_PASSWORD"]) >= 16
    assert ensure_env_file(env_path, template) is False


def test_state_store_persists_and_reloads(tmp_path: Path) -> None:
    path = tmp_path / "data" / "state.json"
    store = StateStore.create(path, [str(tmp_path)])
    store.set(emergency_stop=True, sandbox_mode="full_disk")
    reloaded = StateStore.create(path)
    assert reloaded.get("emergency_stop") is True
    assert reloaded.get("sandbox_mode") == "full_disk"
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert payload["version"] == 1
    assert "saved_at" in payload


def test_state_store_rejects_unknown_field(tmp_path: Path) -> None:
    store = StateStore.create(tmp_path / "state.json", [str(tmp_path)])
    with pytest.raises(ValueError):
        store.patch({"unknown_field": True})


def test_state_store_rejects_invalid_shell(tmp_path: Path) -> None:
    store = StateStore.create(tmp_path / "state.json", [str(tmp_path)])
    with pytest.raises(ValidationError):
        store.patch({"enabled_shells": ["pwsh"], "default_shell": "git_bash"})


def test_state_store_notifies_listener(tmp_path: Path) -> None:
    store = StateStore.create(tmp_path / "state.json", [str(tmp_path)])
    seen: list[dict] = []
    unsubscribe = store.subscribe(seen.append)
    store.set(sandbox_mode="full_disk")
    unsubscribe()
    store.set(sandbox_mode="whitelist")
    assert len(seen) == 1
    assert seen[0]["sandbox_mode"] == "full_disk"


def test_state_store_keeps_all_tool_switches(tmp_path: Path) -> None:
    store = StateStore.create(tmp_path / "state.json", [str(tmp_path)])
    snapshot = store.snapshot()
    assert set(snapshot["tool_switches"]) == set(TOOL_NAMES)
    assert all(snapshot["tool_switches"].values())
    assert default_tool_switches() == snapshot["tool_switches"]


def test_state_store_ignores_unknown_tool_switch_on_load(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    path.write_text(
        json.dumps({"version": 1, "workspaces": [str(tmp_path)], "tool_switches": {"nope": False, "read_file": False}}),
        encoding="utf-8",
    )
    store = StateStore.create(path)
    snapshot = store.snapshot()
    assert "nope" not in snapshot["tool_switches"]
    assert snapshot["tool_switches"]["read_file"] is False


def test_runtime_state_requires_default_shell_enabled(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        RuntimeState(enabled_shells=["pwsh"], default_shell="git_bash", workspaces=[str(tmp_path)])

def test_frozen_env_uses_bundled_template(tmp_path: Path, monkeypatch) -> None:
    import sys

    bundle = tmp_path / "bundle"
    bundle.mkdir()
    (bundle / ".env.example").write_text(
        "PUBLIC_BASE_URL=https://pc.example-tailnet.ts.net\n"
        "TUNNEL_PROVIDER=tailscale\n"
        "OWNER_APPROVAL_PASSWORD=change-me-to-strong-password\n"
        "OAUTH_SIGNING_SECRET=replace-with-64-hex-chars\n",
        encoding="utf-8",
    )
    app_dir = tmp_path / "app"
    app_dir.mkdir()
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(app_dir / "GeminiPCControl.exe"))
    monkeypatch.setattr(sys, "_MEIPASS", str(bundle), raising=False)

    created = ensure_env_file()
    assert created is True
    env_file = app_dir / ".env"
    assert env_file.exists()
    values = dict(
        line.split("=", 1) for line in env_file.read_text(encoding="utf-8").splitlines()
        if line and not line.startswith("#")
    )
    assert values["PUBLIC_BASE_URL"] == "https://pc.example-tailnet.ts.net"
    assert values["TUNNEL_PROVIDER"] == "tailscale"
    assert len(values["OAUTH_SIGNING_SECRET"]) == 64


def test_state_store_readers_do_not_block_during_disk_io(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "data" / "state.json"
    store = StateStore.create(path, [str(tmp_path)])
    entered_io = threading.Event()
    release_io = threading.Event()
    real_replace = os.replace

    def slow_replace(src: os.PathLike[str] | str, dst: os.PathLike[str] | str) -> None:
        if Path(dst) == store.path:
            entered_io.set()
            assert release_io.wait(timeout=5.0)
        real_replace(src, dst)

    monkeypatch.setattr("src.config.os.replace", slow_replace)

    writer = threading.Thread(target=lambda: store.set(emergency_stop=True))
    writer.start()
    try:
        assert entered_io.wait(timeout=2.0)
        # While writer is blocked in os.replace(), readers must not stall on _lock.
        started = time.perf_counter()
        assert store.get("emergency_stop") is True
        snap = store.snapshot()
        elapsed = time.perf_counter() - started
        assert snap["emergency_stop"] is True
        assert elapsed < 0.2
    finally:
        release_io.set()
        writer.join(timeout=5.0)
    assert not writer.is_alive()
    assert json.loads(path.read_text(encoding="utf-8"))["emergency_stop"] is True


def test_state_store_skips_stale_out_of_order_generations(tmp_path: Path) -> None:
    path = tmp_path / "data" / "state.json"
    store = StateStore.create(path, [str(tmp_path)])

    # Capture an older snapshot (gen N) and a newer snapshot (gen N+1)
    with store._lock:
        store._state = store._state.model_copy(update={"emergency_stop": False, "sandbox_mode": "whitelist"})
        older = store._capture_snapshot_locked()
        store._state = store._state.model_copy(update={"emergency_stop": True, "sandbox_mode": "full_disk"})
        newer = store._capture_snapshot_locked()

    # Persist newer first, then attempt to persist older out-of-order
    store._persist_snapshot(newer)
    store._persist_snapshot(older)

    raw = json.loads(path.read_text(encoding="utf-8"))
    assert raw["emergency_stop"] is True
    assert raw["sandbox_mode"] == "full_disk"
    assert store._persisted_generation == newer[0]


async def test_state_store_async_mutations_persist_and_notify(tmp_path: Path) -> None:
    path = tmp_path / "data" / "state.json"
    store = StateStore.create(path, [str(tmp_path)])
    seen: list[dict] = []
    store.subscribe(seen.append)

    with pytest.raises(ValueError):
        await store.async_patch({"unknown_field": True})
    with pytest.raises(ValidationError):
        await store.async_patch({"enabled_shells": ["pwsh"], "default_shell": "git_bash"})

    snap = await store.async_set(sandbox_mode="full_disk")
    assert snap["sandbox_mode"] == "full_disk"
    assert json.loads(path.read_text(encoding="utf-8"))["sandbox_mode"] == "full_disk"
    assert len(seen) == 1

    # No-op patch does not notify again
    await store.async_patch({"sandbox_mode": "full_disk"})
    assert len(seen) == 1

    reset_snap = await store.async_reset(emergency_stop=True)
    assert reset_snap["emergency_stop"] is True
    assert json.loads(path.read_text(encoding="utf-8"))["emergency_stop"] is True
    assert len(seen) == 2

    await store.async_set_leases([{"lease_id": "lse_async1"}])
    assert json.loads(path.read_text(encoding="utf-8"))["scoped_leases"] == [{"lease_id": "lse_async1"}]


async def test_async_lease_persistence_keeps_event_loop_responsive(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from src.security.approval import ApprovalQueue

    ws = tmp_path / "ws"
    ws.mkdir()
    path = tmp_path / "data" / "state.json"
    store = StateStore.create(path, [str(ws)])
    queue = ApprovalQueue(state_store=store)

    leases = []
    for idx in range(50):
        lease = await queue.async_grant_scoped_lease(
            minutes=20,
            workspaces=[str(ws)],
            capabilities=("workspace_write", "workspace_script"),
            client_id=f"client-{idx}",
            summary=f"lease-{idx}",
        )
        leases.append(lease)

    # Inject a simulated 40ms disk stall in os.replace to ensure the event loop is not blocked.
    real_replace = os.replace

    def delayed_replace(src: os.PathLike[str] | str, dst: os.PathLike[str] | str) -> None:
        if Path(dst) == store.path:
            time.sleep(0.04)
        real_replace(src, dst)

    monkeypatch.setattr("src.config.os.replace", delayed_replace)

    max_lag_ms = 0.0
    stop = False

    async def monitor_loop() -> None:
        nonlocal max_lag_ms
        interval = 0.005
        while not stop:
            t0 = time.perf_counter()
            await asyncio.sleep(interval)
            lag_ms = max(0.0, (time.perf_counter() - t0 - interval) * 1000.0)
            if lag_ms > max_lag_ms:
                max_lag_ms = lag_ms

    monitor_task = asyncio.create_task(monitor_loop())
    try:
        base_now = time.time() + 10.0
        for step in range(4):
            now = base_now + step * 6.0
            matched = await queue.async_match_lease(
                "write_file",
                {"path": str(ws / "a.txt")},
                client_id="client-0",
                now=now,
            )
            assert matched is not None
            matched_by_id = await queue.async_match_lease_by_id(
                leases[1].lease_id,
                "run_workspace_script",
                {"workspace_root": str(ws)},
                client_id="client-1",
                now=now,
            )
            assert matched_by_id is not None
    finally:
        stop = True
        await monitor_task

    # Each replace slept 40ms on a worker thread; event-loop lag must remain well below 40ms.
    assert max_lag_ms < 25.0
    raw = json.loads(path.read_text(encoding="utf-8"))
    assert len(raw["scoped_leases"]) == 50

