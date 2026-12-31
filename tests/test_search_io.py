"""Deterministic search ordering, resource ownership and early exits."""
from __future__ import annotations

import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

from src.config import Settings, StateStore
from src.mcp_server import tools_fs
from src.mcp_server.common import ToolDeps


@pytest.mark.parametrize("stop", ["results", "deadline", "mid_read", "open_error", "read_error", "exhausted"])
def test_search_overlaps_only_opens_and_closes_unused_handles(
    settings: Settings, store: StateStore, monkeypatch: pytest.MonkeyPatch, stop: str,
) -> None:
    deps = ToolDeps.build(settings, store)
    root = Path(settings.default_workspaces[0]).resolve()
    root.mkdir(exist_ok=True)
    names = [f"file_{i:02d}.txt" for i in range(24)]
    for name in names + [".env"]:
        (root / name).write_bytes(b"hit\n")
    (root / ".git").mkdir()
    (root / ".git" / "ignored").write_bytes(b"hit\n")
    second = threading.Event()
    expired = threading.Event()
    mutex = threading.Lock()
    real_open = Path.open
    handles = []
    reads = []
    active = peak = 0
    caller = threading.get_ident()

    class Tracked:
        def __init__(self, path: Path):
            self.path = path
            self.stream = real_open(path, "rb")

        def __enter__(self):
            return self

        def __exit__(self, *_):
            self.close()

        def close(self):
            nonlocal active
            if not self.stream.closed:
                self.stream.close()
                with mutex:
                    active -= 1

        def read(self, n):
            assert threading.get_ident() == caller
            reads.append(self.path.name)
            if stop == "read_error":
                raise RuntimeError("reader failed")
            if stop == "mid_read":
                expired.set()
                return b"filler\n" * 512 + self.stream.read(n)
            return self.stream.read(n)

    def track(path, mode="r", *args, **kwargs):
        nonlocal active, peak
        if mode != "rb" or root not in path.parents:
            return real_open(path, mode, *args, **kwargs)
        assert path.parent == root and path.name in names
        if path.name == names[0]:
            assert second.wait(3), "independent opens serialized"
            if stop == "open_error":
                raise RuntimeError("opener failed")
        if path.name == names[1]:
            if stop == "deadline":
                expired.set()
            second.set()
        if path.name == names[2]:
            raise PermissionError("unavailable")
        stream = Tracked(path)
        with mutex:
            handles.append(stream)
            active += 1
            peak = max(peak, active)
        return stream

    monkeypatch.setattr(Path, "open", track)
    monkeypatch.setattr(tools_fs, "time", SimpleNamespace(monotonic=lambda: 100.0 if expired.is_set() else 0.0))
    if stop in {"open_error", "read_error"}:
        with pytest.raises(RuntimeError, match="opener failed" if stop == "open_error" else "reader failed"):
            tools_fs.search_files(deps, "hit", str(root))
        assert reads == ([] if stop == "open_error" else names[:1])
    elif stop == "mid_read":
        result = tools_fs.search_files(deps, "hit", str(root), is_regex=True)
        assert result["truncate_reason"] == "time_budget" and result["count"] == 0
        assert reads == names[:1]
    else:
        result = tools_fs.search_files(deps, "hit", str(root), max_results=2 if stop == "results" else 50)
        expected = names[:2] if stop == "results" else ([] if stop == "deadline" else names[:2] + names[3:])
        assert reads == expected
        assert [m["relative"] for m in result["matches"]] == expected
        assert result["scanned_files"] == len(expected)
        assert result.get("truncate_reason") == {"results": "max_results", "deadline": "time_budget"}.get(stop)
    assert 1 <= peak <= 4 and active == 0
    assert all(f.stream.closed for f in handles)


@pytest.mark.parametrize("cap", ["files", "bytes"])
def test_search_does_not_open_past_remaining_budget(
    settings: Settings, store: StateStore, monkeypatch: pytest.MonkeyPatch, cap: str,
) -> None:
    deps = ToolDeps.build(settings, store)
    root = Path(settings.default_workspaces[0]).resolve()
    root.mkdir(exist_ok=True)
    names = [f"item_{i:02d}.txt" for i in range(24)]
    for name in names:
        (root / name).write_bytes(b"word")
    if cap == "bytes":
        monkeypatch.setattr(tools_fs, "MAX_SEARCH_TOTAL_BYTES", 8)
    else:
        monkeypatch.setattr(tools_fs, "MAX_SEARCH_FILES", 2)
    real_open = Path.open
    opened = []

    def track(path, mode="r", *args, **kwargs):
        if path.parent == root and mode == "rb":
            opened.append(path.name)
        return real_open(path, mode, *args, **kwargs)

    monkeypatch.setattr(Path, "open", track)
    result = tools_fs.search_files(deps, "absent", str(root))
    assert sorted(opened) == names[:2]
    assert result["scanned_files"] == 2
    assert result["truncate_reason"] == "max_" + cap
