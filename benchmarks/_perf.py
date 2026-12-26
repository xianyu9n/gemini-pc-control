"""Bounded workloads and isolated fixtures for the opt-in local benchmarks."""
from __future__ import annotations

import secrets
import tempfile
import time
import tracemalloc
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import TypeVar

from pydantic import SecretStr

from src.config import Settings, StateStore
from src.mcp_server.common import ToolDeps

from .bench_agent_protocol import _free_port
from .harness import percentile

T = TypeVar("T")
MIB = 1024 * 1024


@dataclass(frozen=True)
class Workload:
    samples: int = 3
    files: int = 48
    transfer_mib: int = 1
    operations: int = 100
    reloads: int = 1
    output_lines: int = 1600
    clients: int = 4

    def __post_init__(self) -> None:
        for name, maximum in (
            ("samples", 100), ("files", 5000), ("transfer_mib", 50), ("operations", 10000),
            ("reloads", 10), ("output_lines", 50000), ("clients", 64),
        ):
            value = getattr(self, name)
            if type(value) is not int or not 1 <= value <= maximum:
                raise ValueError(f"{name} must be 1..{maximum}")


def measured(fn: Callable[[], T]) -> tuple[T, float]:
    start = time.perf_counter()
    result = fn()
    return result, (time.perf_counter() - start) * 1000.0


def peak_bytes(fn: Callable[[], T]) -> tuple[T, int]:
    if tracemalloc.is_tracing():
        raise RuntimeError("run standalone: an existing memory trace would bias this measurement")
    tracemalloc.start()
    try:
        value = fn()
        return value, tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()


def timings(values: list[float]) -> dict[str, float]:
    if not values:
        raise ValueError("no samples")
    return {f"p{p}_ms": percentile(values, p) for p in (50, 95, 99)}


def rate(units: float, elapsed_ms: float) -> float:
    return 1000.0 * units / max(1e-9, elapsed_ms)


@contextmanager
def fixture() -> Iterator[tuple[Path, ToolDeps]]:
    """Never use the operator's workspace, .env, state, audit log or tunnel."""
    with tempfile.TemporaryDirectory(prefix="mcp_bench_local_") as tmp:
        root = Path(tmp)
        ws = root / "workspace"
        ws.mkdir()
        public, admin = _free_port(), _free_port()
        while public == admin:
            admin = _free_port()
        settings = Settings(
            public_base_url=f"http://127.0.0.1:{public}", public_port=public, admin_port=admin,
            tunnel_provider="none", owner_approval_password=SecretStr(secrets.token_urlsafe(24)),
            oauth_signing_secret=SecretStr(secrets.token_hex(32)), approval_pin=SecretStr("2058"),
            default_workspaces=[str(ws)], data_dir=root / "data", log_dir=root / "log",
        )
        state = StateStore.create(settings.data_dir / "state.json", [str(ws)])
        deps = ToolDeps.build(settings, state)
        try:
            yield ws, deps
        finally:
            deps.audit.close()
