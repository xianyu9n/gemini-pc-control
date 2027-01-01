"""Synthetic filesystem, transfer, process and media profiles. No desktop capture."""
from __future__ import annotations

import asyncio
import base64
import hashlib
import io
import sys
import time
import tracemalloc
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import httpx
import psutil
from PIL import Image

from src.mcp_server import proc, tools_fs, tools_system, tools_transfer
from src.mcp_server.common import ToolDeps
from src.mcp_server.tasks import MAX_RING_LINES

from ._perf import MIB, Workload, fixture, measured, peak_bytes, rate, timings


def _tree(ws: Path, deps: ToolDeps, cfg: Workload) -> dict[str, Any]:
    root = ws / "tree"
    payload = b"# synthetic\n" + b"m = 1234\n" * 1136
    for i in range(cfg.files):
        f = root / f"block{i // 50}" / "pkg" / "src" / f"synthetic_{i}.py"
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_bytes(payload)
    for skip in (".git", "node_modules"):
        ignored = root / skip
        ignored.mkdir()
        (ignored / "skip.txt").write_bytes(b"never_report_ignored")
    searches, listings, scanned, listed = [], [], 0, 0
    for _ in range(cfg.samples):
        listing, duration = measured(lambda: tools_fs.list_directory(deps, str(root), 8, 1000))
        listings.append(duration)
        listed += sum(not name.endswith("/") for names in listing["dirs"].values() for name in names)
        search, duration = measured(lambda: tools_fs.search_files(deps, "never_report_ignored", str(root)))
        if search["count"] != 0 or not search["scanned_files"]:
            raise RuntimeError("synthetic tree traversal missed the expected workload")
        searches.append(duration)
        scanned += search["scanned_files"]
    # Exercise the time-budget branch with an artificial clock and harmless
    # expression. This is not a benchmark of adversarial regular expressions.
    with patch.object(tools_fs, "time") as clock:
        clock.monotonic.side_effect = [1.0, 1.0 + tools_fs.MAX_SEARCH_SECONDS + 1.0]
        control = tools_fs.search_files(deps, r"^fixture$", str(root), is_regex=True)
    return {
        "deadline_misses": int(control.get("truncate_reason") != "time_budget"),
        "list": {**timings(listings), "files_s": rate(listed, sum(listings)), "truncated": listing["truncated"]},
        "search": {**timings(searches), "files_s": rate(scanned, sum(searches)),
                   "mib_s": rate(scanned * len(payload) / MIB, sum(searches)),
                   "scanned": scanned, "truncated": search["truncated"]},
    }


def _writes(ws: Path, deps: ToolDeps, cfg: Workload) -> dict[str, Any]:
    path = ws / "edit.txt"
    content = "before\n" + ("a" * 4096)
    path.write_bytes(content.encode())
    writes, edits = [], []
    logical, snapshot = 0, 0
    for _ in range(cfg.samples):
        for op, samples in (
            (lambda: tools_fs.write_file(deps, str(path), content, overwrite=True), writes),
            (lambda: tools_fs.edit_file(deps, str(path), "before", "after"), edits),
        ):
            before = path.stat().st_size
            info, elapsed = measured(op)
            if not info.get("undo_id"):
                raise RuntimeError("missing snapshot")
            logical += path.stat().st_size
            snapshot += before
            samples.append(elapsed)
    return {"write": timings(writes), "edit": timings(edits), "logical_write_ratio": 1 + snapshot / logical}


async def _transfer(ws: Path, deps: ToolDeps, cfg: Workload) -> dict[str, Any]:
    path = ws / "transfer.bin"
    # Non-periodic data: duplicates or a chunk permutation must fail the whole-file digest.
    source = hashlib.shake_256(b"local-bench-v1").digest(cfg.transfer_mib * MIB)
    expected = hashlib.sha256(source).hexdigest()
    chunk = 512 * 1024
    path.write_bytes(source)
    hash_bytes = 0
    real_hash = tools_transfer._stream_sha256

    def observed(*args: Any, **kwargs: Any) -> tuple[str, int]:
        nonlocal hash_bytes
        result = real_hash(*args, **kwargs)
        hash_bytes += result[1]
        return result

    def pull() -> None:
        digest = hashlib.sha256()
        for i in range(len(source) // chunk):
            result = tools_transfer.read_binary_file(deps, str(path), i, chunk)
            if not isinstance(result, dict) or result["sha256"] != expected:
                raise RuntimeError("source hash mismatch")
            digest.update(base64.b64decode(result["base64"], validate=True))
        if digest.hexdigest() != expected:
            raise RuntimeError("reassembled payload mismatch")

    with patch.object(tools_transfer, "_stream_sha256", observed):
        (_, elapsed), peak = peak_bytes(lambda: measured(pull))

    push_chunk = min(chunk, max(64 * 1024, len(source) // 4))
    push_slices = [source[i : i + push_chunk] for i in range(0, len(source), push_chunk)]
    push_b64 = [base64.b64encode(part).decode("ascii") for part in push_slices]
    running = hashlib.sha256()
    push_digests = []
    for part in push_slices:
        running.update(part)
        push_digests.append(running.hexdigest())
    push_stream_bytes = 0

    def observed_push(*args: Any, **kwargs: Any) -> tuple[str, int]:
        nonlocal push_stream_bytes
        result = real_hash(*args, **kwargs)
        push_stream_bytes += result[1]
        return result

    def push() -> None:
        info: dict[str, Any] = {}
        for idx, (encoded, part_digest) in enumerate(zip(push_b64, push_digests, strict=True)):
            info = tools_transfer.write_binary_file(
                deps, str(path), encoded, append=idx > 0, expected_sha256=part_digest
            )
        if not info.get("verified") or info.get("total_bytes") != len(source) or info.get("sha256") != expected:
            raise RuntimeError("append validation missing")

    with patch.object(tools_transfer, "_stream_sha256", observed_push):
        (_, push_ms), push_peak = peak_bytes(lambda: measured(push))
    # A module-local facade: never modify process-wide HTTP/DNS behavior.
    def make_client(**options: Any) -> httpx.AsyncClient:
        transport = httpx.MockTransport(lambda _: httpx.Response(200, content=source))
        return httpx.AsyncClient(transport=transport, **options)

    fake_http = SimpleNamespace(AsyncClient=make_client, URL=httpx.URL, Timeout=httpx.Timeout, HTTPError=httpx.HTTPError)
    check = SimpleNamespace(host="fixture.invalid", addresses={"192.0.2.1"})
    with (patch.object(tools_transfer, "httpx", fake_http),
          patch.object(tools_transfer, "validate_public_url", return_value=check)):
        tracemalloc.start()
        try:
            start = time.perf_counter()
            result = await tools_transfer.download_url_to_workspace(
                deps, "https://fixture.invalid/test", str(ws / "mock.bin"))
            mock_ms = (time.perf_counter() - start) * 1000
            mock_peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
    if result["sha256"] != expected or result["bytes"] != len(source):
        raise RuntimeError("mock download mismatch")
    return {"pull_mib_s": rate(cfg.transfer_mib, elapsed), "pull_ms": elapsed, "read_peak_bytes": peak,
            "hash_read_ratio": hash_bytes / len(source), "chunks": len(source) // chunk,
            "push_mib_s": rate(cfg.transfer_mib, push_ms), "push_ms": push_ms, "write_peak_bytes": push_peak,
            "push_chunks": len(push_slices), "hash_write_ratio": (len(source) + push_stream_bytes) / len(source),
            "mock_download_mib_s": rate(cfg.transfer_mib, mock_ms), "mock_peak_bytes": mock_peak}


def _media(deps: ToolDeps, cfg: Workload) -> dict[str, Any]:
    # Use synthetic pixels and process rows; never collect the user's real screen/process names.
    raw = Image.new("RGB", (1920, 1080), color=(30, 115, 204))
    sample, resize = measured(lambda: raw.resize((1280, 720), Image.Resampling.LANCZOS))
    buf = io.BytesIO()
    _, encode = measured(lambda: sample.save(buf, format="JPEG", quality=75, optimize=True))
    fake_rows = [SimpleNamespace(info={"pid": i, "name": "fake", "memory_info": SimpleNamespace(rss=i * 4096)})
                 for i in range(500)]
    fake_psutil = SimpleNamespace(
        process_iter=lambda attrs: iter(fake_rows), cpu_percent=lambda interval: 0.0, cpu_count=lambda logical: 4,
        virtual_memory=lambda: SimpleNamespace(total=MIB, used=MIB, available=0, percent=100),
        disk_partitions=lambda all: [], boot_time=lambda: 1_600_000_000,
    )
    fake_platform = SimpleNamespace(system=lambda: "fixture", release=lambda: "1", version=lambda: "1",
                                    machine=lambda: "synthetic")
    with (patch.object(tools_system, "psutil", fake_psutil),
          patch.object(tools_system, "platform", fake_platform),
          patch.object(tools_system, "socket", SimpleNamespace(gethostname=lambda: "fixture")),
          patch.object(tools_system, "_cpu_primed", False)):
        samples = [measured(tools_system._process_table)[1] for _ in range(cfg.samples)]
        status = [measured(lambda: tools_system.get_system_status(deps))[1] for _ in range(cfg.samples)]
    # Replace MSS before invoking the public image path. No real monitor or frame is opened.
    shot = SimpleNamespace(size=raw.size, bgra=raw.tobytes("raw", "BGRX"))
    capture = SimpleNamespace(monitors=[{}], grab=lambda monitor: shot)
    with patch.dict(sys.modules, {"mss": SimpleNamespace(MSS=lambda: nullcontext(capture))}):
        _, pipeline = measured(lambda: tools_system.take_screenshot(deps, max_width=1280, quality=75))
    return {"resize_ms": resize, "jpeg_ms": encode, "jpeg_bytes": buf.tell(), "mock_image_ms": pipeline,
            "synthetic_process_table": timings(samples), "synthetic_status": timings(status)}


async def _processes(ws: Path, deps: ToolDeps, cfg: Workload) -> dict[str, Any]:
    if sys.platform != "win32":
        return {"skipped": "process-tree stop requires the Windows job/taskkill implementation"}
    results: dict[str, Any] = {}
    for name, binary, args in (
        ("bash", Path(r"C:\Program Files\Git\bin\bash.exe"), ["--noprofile", "--norc", "-c", "echo ok"]),
        ("pwsh", Path(r"C:\Program Files\PowerShell\7\pwsh.exe"), ["-NoProfile", "-NonInteractive", "-Command", "echo ok"]),
    ):
        if not binary.is_file():
            results[name] = {"skipped": "not installed at standard location"}
            continue
        samples = []
        for _ in range(cfg.samples):
            result = await proc.run_process([str(binary), *args], cwd=ws, timeout=15)
            if result.exit_code != 0 or result.stdout.strip() != "ok":
                raise RuntimeError(f"{name} startup failed")
            samples.append(result.duration_ms)
        results[name] = timings(samples)

    manager = deps.tasks
    try:
        program = f"print('x'*70000); print('fixture\\n'*{cfg.output_lines},end='')"
        start, cpu_start = time.perf_counter(), time.process_time()
        task = await manager.start(  # noqa: S604 - shell is a TaskRecord label, only argv is executed.
            command="synthetic output", shell="fixture", cwd=str(ws),
            argv=[sys.executable, "-I", "-B", "-c", program])
        if task.waiter_task is None:
            raise RuntimeError("task was not scheduled")
        await asyncio.wait_for(asyncio.shield(task.waiter_task), 20)
        if task.exit_code != 0:
            raise RuntimeError("synthetic producer failed")
        results["reader_cpu_ms"] = (time.process_time() - cpu_start) * 1000
        results["lines_s"] = (cfg.output_lines + 1) / (time.perf_counter() - start)
        results["ring_lines"] = len(task.lines)
        results["ring_payload_bytes"] = sum(len(raw) for raw, _ in task.lines)
        expected = max(0, cfg.output_lines + 1 - MAX_RING_LINES)
        results["drop_count_error"] = abs(expected - task.dropped_lines)
        # A bounded child, not just the manager's direct process. Require actual
        # startup before stop; otherwise an empty process-tree test could pass.
        child = ("import os,time,pathlib; pathlib.Path('bench-child.pid').write_text(str(os.getpid())); "
                 "time.sleep(8)")
        parent = f"import sys,subprocess; subprocess.run([sys.executable,'-I','-B','-c',{child!r}],check=True)"
        sleeper = await manager.start(  # noqa: S604 - label only; no shell spawned.
            command="synthetic bounded parent and child", shell="fixture", cwd=str(ws),
            argv=[sys.executable, "-I", "-B", "-c", parent])
        owned = psutil.Process(sleeper.process.pid)
        pid_file = ws / "bench-child.pid"
        for _ in range(150):
            if pid_file.is_file() and pid_file.stat().st_size:
                break
            await asyncio.sleep(0.02)
        else:
            raise RuntimeError("owned synthetic child did not start")
        descendants = owned.children(recursive=True)
        if int(pid_file.read_text()) not in {p.pid for p in descendants}:
            raise RuntimeError("missing expected child in bounded process tree")
        start = time.perf_counter()
        await manager.stop(sleeper.id)
        results["stop_ms"] = (time.perf_counter() - start) * 1000
        _, alive = psutil.wait_procs([owned, *descendants], timeout=1)
        results["residual_processes"] = len(alive)
        results["observed_children"] = len(descendants)
        return results
    finally:
        await manager.stop_all()


async def run_tools_async(config: Workload) -> dict[str, Any]:
    with fixture() as (ws, deps):
        return {"fs": {**_tree(ws, deps, config), **_writes(ws, deps, config)},
                "binary": await _transfer(ws, deps, config), "media": _media(deps, config),
                "process": await _processes(ws, deps, config)}


def run_tools_suite(config: Workload) -> dict[str, Any]:
    return asyncio.run(run_tools_async(config))
