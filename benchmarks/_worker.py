"""Private loopback worker for the benchmark; never open a checkout's .env."""
from __future__ import annotations

import asyncio
import os
import sys
from pathlib import Path

from src.config import Settings, StateStore
from src.main_server import _run_worker, configure_logging


def main() -> None:
    if len(sys.argv) != 2 or os.environ.get("MCP_BENCH_FIXTURE") != "1":
        raise SystemExit("run through benchmarks.run")
    settings = Settings.from_env(os.environ)
    if settings.host != "127.0.0.1" or settings.tunnel_provider != "none":
        raise SystemExit("expected a private loopback fixture")
    configure_logging("warning")
    state = StateStore.create(settings.data_dir / "state.json", settings.default_workspaces)
    asyncio.run(_run_worker(settings, state, public_bind_port=0, admin_bind_port=0, ready_file=Path(sys.argv[1])))


if __name__ == "__main__":
    main()
