"""Unit, concurrency, and regression tests for chunked & offloaded approval payload hashing."""

from __future__ import annotations

import asyncio
import gc
import hashlib
import json
import time
import tracemalloc
from pathlib import Path
from typing import Any, Mapping

import pytest
from mcp.server.mcpserver.exceptions import ToolError

from src.config import Settings, StateStore
from src.mcp_server.common import ToolDeps
from src.mcp_server.tools_approval import confirm_pending_action
from src.security.approval import (
    _ASYNC_OFFLOAD_STR_THRESHOLD,
    _UTF8_CHUNK_CHARS,
    ApprovalQueue,
    async_canonical_payload_hash,
    canonical_payload_hash,
)
from src.security.audit import AuditLog
from src.security.gate import ToolGuard
from src.security.sandbox import Sandbox
from src.security.undo import UndoStore


def _reference_single_shot_hash(tool: str, arguments: Mapping[str, Any]) -> str:
    """Reference pre-chunking single-shot SHA-256 implementation."""
    digest = hashlib.sha256()
    digest.update(tool.encode("utf-8"))
    digest.update(b"\x00")
    for key in sorted(arguments.keys(), key=str):
        digest.update(str(key).encode("utf-8"))
        digest.update(b"=")
        val = arguments[key]
        if isinstance(val, str):
            digest.update(b"s:")
            digest.update(val.encode("utf-8", errors="surrogatepass"))
        elif isinstance(val, (bytes, bytearray)):
            digest.update(b"b:")
            digest.update(val)
        else:
            encoded = json.dumps(val, sort_keys=True, ensure_ascii=False, default=str)
            digest.update(b"j:")
            digest.update(encoded.encode("utf-8"))
        digest.update(b"\x1e")
    return digest.hexdigest()


@pytest.mark.parametrize(
    ("label", "args"),
    [
        ("empty_str", {"content": ""}),
        ("below_chunk", {"content": "a" * (_UTF8_CHUNK_CHARS - 1)}),
        ("exact_chunk", {"content": "b" * _UTF8_CHUNK_CHARS}),
        ("above_chunk", {"content": "c" * (_UTF8_CHUNK_CHARS + 1)}),
        ("multi_chunk_ascii", {"content": "x" * (2 * _UTF8_CHUNK_CHARS + 17)}),
        (
            "multibyte_utf8_across_boundaries",
            {"content": ("中文🚀Ω" * ((_UTF8_CHUNK_CHARS // 3) + 50))},
        ),
        (
            "lone_surrogates_small",
            {"a": "\ud800", "b": "\udfff", "c": "prefix\ud800middle\udfffsuffix"},
        ),
        (
            "lone_surrogates_at_chunk_boundary",
            {
                "content": (
                    "a" * (_UTF8_CHUNK_CHARS - 1)
                    + "\ud800"
                    + "\udfff"
                    + "b" * (_UTF8_CHUNK_CHARS - 2)
                    + "\ud800\udc00"
                    + "end"
                )
            },
        ),
        (
            "bytes_and_bytearray",
            {
                "raw_bytes": b"\x00\xff" * 40000,
                "raw_ba": bytearray(b"binary-payload-" * 5000),
            },
        ),
        (
            "nested_json_small",
            {"meta": {"tags": ["a", "中文", 123, True, None], "nested": {"k": "v"}}},
        ),
        (
            "nested_json_exceeding_chunk",
            {
                "items": [f"entry-{i}-中文-🚀" for i in range(4000)],
                "flag": True,
            },
        ),
    ],
)
def test_chunked_canonical_payload_hash_matches_reference(label: str, args: dict[str, Any]) -> None:
    expected = _reference_single_shot_hash("write_file", args)
    actual = canonical_payload_hash("write_file", args)
    assert actual == expected, f"Digest mismatch for case {label}"


async def test_async_canonical_payload_hash_threshold_gating(monkeypatch: pytest.MonkeyPatch) -> None:
    offload_calls: list[str] = []
    real_to_thread = asyncio.to_thread

    async def _spy_to_thread(func: Any, /, *args: Any, **kwargs: Any) -> Any:
        offload_calls.append(getattr(func, "__name__", str(func)))
        return await real_to_thread(func, *args, **kwargs)

    monkeypatch.setattr(asyncio, "to_thread", _spy_to_thread)

    # Small shell command and lease request should hash inline without thread-pool dispatch.
    small_cmd = {"command": "rm -rf ./demo"}
    lease_args = {
        "workspaces": ["C:/work/ws"],
        "capabilities": ["workspace_write", "dev_commands"],
        "minutes": 20,
        "command_prefixes": ["pytest"],
        "summary": "20 min dev lease",
    }
    assert await async_canonical_payload_hash("run_bash", small_cmd) == canonical_payload_hash("run_bash", small_cmd)
    assert await async_canonical_payload_hash("request_work_lease", lease_args) == canonical_payload_hash(
        "request_work_lease", lease_args
    )
    assert offload_calls == []

    # Large payload exceeding threshold should offload via asyncio.to_thread.
    large_args = {"path": "C:/work/out.txt", "content": "x" * (_ASYNC_OFFLOAD_STR_THRESHOLD + 128)}
    digest = await async_canonical_payload_hash("write_file", large_args)
    assert digest == canonical_payload_hash("write_file", large_args)
    assert offload_calls == ["canonical_payload_hash"]


async def test_async_create_proposal_and_closed_queue() -> None:
    queue = ApprovalQueue(proposal_ttl_seconds=60.0)

    async def _noop() -> str:
        return "ok"

    args = {"path": "C:/work/big.txt", "content": "hello-" * 5000}
    proposal = await queue.async_create_proposal(
        "write_file",
        args,
        risk_level="critical",
        requires_pin=True,
        reason="large write",
        action=_noop,
    )
    assert proposal.payload_hash == canonical_payload_hash("write_file", args)
    assert queue.get_proposal(proposal.id) is proposal

    await queue.aclose()
    with pytest.raises(RuntimeError):
        await queue.async_create_proposal(
            "write_file",
            args,
            risk_level="critical",
            requires_pin=True,
            reason="closed",
            action=_noop,
        )


def _make_deps(tmp_path: Path, settings: Settings, store: StateStore) -> ToolDeps:
    audit = AuditLog(tmp_path / "audit.jsonl")
    approvals = ApprovalQueue(proposal_ttl_seconds=60.0)
    guard = ToolGuard(settings, store, audit=audit, approvals=approvals)
    return ToolDeps(
        settings=settings,
        state=store,
        sandbox=Sandbox(settings, store),
        audit=audit,
        approvals=approvals,
        guard=guard,
        undo=UndoStore(tmp_path / "undo"),
        tasks=None,  # type: ignore[arg-type]
    )


async def test_concurrent_confirm_pending_action_executes_at_most_once(
    tmp_path: Path, settings: Settings, store: StateStore
) -> None:
    deps = _make_deps(tmp_path, settings, store)
    executions = 0

    async def _action() -> dict[str, Any]:
        nonlocal executions
        executions += 1
        return {"ok": True, "count": executions}

    try:
        args = {"path": str(tmp_path / "big.txt"), "content": "A" * (2 * 1024 * 1024)}
        created = await deps.guard.run("write_file", args, "critical", _action)
        approval_id = created["approval_id"]
        pin = settings.approval_pin_value

        results = await asyncio.gather(
            confirm_pending_action(deps, approval_id, approved=True, pin=pin),
            confirm_pending_action(deps, approval_id, approved=True, pin=pin),
            return_exceptions=True,
        )
        successes = [r for r in results if isinstance(r, dict)]
        failures = [r for r in results if isinstance(r, ToolError)]
        assert len(successes) == 1
        assert len(failures) == 1
        assert executions == 1
        assert deps.approvals.get_proposal(approval_id) is None
    finally:
        await deps.approvals.aclose()
        deps.audit.close()


async def test_confirm_pending_action_rejects_mutated_large_payload(
    tmp_path: Path, settings: Settings, store: StateStore
) -> None:
    deps = _make_deps(tmp_path, settings, store)
    executed = False

    async def _action() -> dict[str, Any]:
        nonlocal executed
        executed = True
        return {"ok": True}

    try:
        args = {"path": str(tmp_path / "big.txt"), "content": "B" * (2 * 1024 * 1024)}
        created = await deps.guard.run("write_file", args, "critical", _action)
        approval_id = created["approval_id"]
        proposal = deps.approvals.get_proposal(approval_id)
        assert proposal is not None
        # Mutate payload in memory after proposal creation.
        proposal.arguments["content"] = "X" + proposal.arguments["content"][1:]

        with pytest.raises(ToolError, match="完整性校验失败"):
            await confirm_pending_action(deps, approval_id, approved=True, pin=settings.approval_pin_value)

        assert executed is False
        assert deps.approvals.get_proposal(approval_id) is None
    finally:
        await deps.approvals.aclose()
        deps.audit.close()


async def test_large_payload_approval_event_loop_lag_and_bounded_memory(
    tmp_path: Path, settings: Settings, store: StateStore
) -> None:
    """Regression test: large payload hashing stays off the event loop and uses O(1) transient RAM."""
    payload_2mib = "M" * (2 * 1024 * 1024)
    payload_16mib = "M" * (16 * 1024 * 1024)

    def _peak_hash_bytes(text: str) -> int:
        gc.collect()
        tracemalloc.start()
        try:
            canonical_payload_hash("write_file", {"path": str(tmp_path / "a.txt"), "content": text})
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        return peak

    peak_2mib = _peak_hash_bytes(payload_2mib)
    peak_16mib = _peak_hash_bytes(payload_16mib)
    # Peak transient memory must stay well under 1 MiB and not scale linearly with 8x larger payload.
    assert peak_2mib < 1024 * 1024, f"2 MiB peak RAM too high: {peak_2mib} bytes"
    assert peak_16mib < 1024 * 1024, f"16 MiB peak RAM too high: {peak_16mib} bytes"

    deps = _make_deps(tmp_path, settings, store)

    async def _noop() -> dict[str, Any]:
        return {"ok": True}

    heartbeat_lags_ms: list[float] = []
    stop_hb = asyncio.Event()
    interval = 0.010

    async def _heartbeat() -> None:
        last = time.perf_counter()
        while not stop_hb.is_set():
            await asyncio.sleep(interval)
            now = time.perf_counter()
            heartbeat_lags_ms.append(max(0.0, (now - last - interval) * 1000.0))
            last = now

    hb_task = asyncio.create_task(_heartbeat())
    try:
        await asyncio.sleep(interval)
        created = await deps.guard.run(
            "write_file",
            {"path": str(tmp_path / "huge.txt"), "content": payload_16mib},
            "critical",
            _noop,
        )
        result = await confirm_pending_action(
            deps,
            created["approval_id"],
            approved=True,
            pin=settings.approval_pin_value,
        )
        assert result == {"ok": True}
    finally:
        stop_hb.set()
        await hb_task
        await deps.approvals.aclose()
        deps.audit.close()

    assert heartbeat_lags_ms, "10 ms heartbeat should have ticked during large payload approval"
    assert max(heartbeat_lags_ms) < 50.0, f"Event loop stalled for {max(heartbeat_lags_ms):.1f} ms"
