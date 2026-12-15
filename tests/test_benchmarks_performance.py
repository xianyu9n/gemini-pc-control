"""Issue #12 short regression probes use temporary data, never a production instance."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from benchmarks import run
from benchmarks._perf import Workload
from benchmarks.bench_auth import run_auth_suite
from benchmarks.bench_codemode import run_codemode_suite
from benchmarks.bench_gateway import run_gateway_suite
from benchmarks.bench_soak import _slope, run_soak_suite
from benchmarks.bench_tools import run_tools_suite
from benchmarks.harness import METRIC_SPECS, compare_reports, flatten_metrics, format_summary_markdown, hard_failures

SMOKE = Workload(samples=1, files=4, operations=8, clients=2, output_lines=700)


def test_bound_options_and_avoid_unrequested_soak(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(ValueError):
        Workload(operations=10001)
    with pytest.raises(ValueError):
        Workload(transfer_mib=0)
    with pytest.raises(SystemExit):
        run.main(["--operations", "5000"])
    with pytest.raises(SystemExit):
        run.main(["--suite", "soak", "--operations", "4", "--reloads", "5"])
    with pytest.raises(SystemExit):
        run.main(["--fail-on-regression"])
    monkeypatch.setattr(run, "run_agent_protocol_suite", lambda: {})
    monkeypatch.setattr(run, "run_security_suite", lambda: {})
    for key in run.PERF:
        monkeypatch.setitem(run.PERF, key, lambda _: {})
    assert set(run.run_all()) == {"meta", "security", "agent", "tools", "codemode", "gateway", "auth"}


def test_perf_metric_comparison_and_independent_redlines() -> None:
    assert len(METRIC_SPECS) == len({spec.key for spec in METRIC_SPECS})
    before = {"gateway": {"reload": {"admin_sse_disconnect_pct": 100}}, "tools": {"binary": {"pull_mib_s": 30}}}
    after = {"gateway": {"reload": {"admin_sse_disconnect_pct": 100}}, "tools": {"binary": {"pull_mib_s": 20}}}
    assert hard_failures(after) == ["gateway.reload.admin_sse_disconnect_pct"]
    assert "Failed hard invariants" in format_summary_markdown(after)
    observed = {d.key: d.status for d in compare_reports(before, after)}
    assert observed["tools.binary.pull_mib_s"] == "REGRESSED"
    assert observed["gateway.reload.admin_sse_disconnect_pct"] == "UNCHANGED"
    assert hard_failures({"auth": {"sessions": {"outside_grace_revoked_pct": 99}}})
    assert hard_failures({"codemode": {"cleanup": {"residual_processes": 1}}})
    incomplete = {"meta": {"suite": "gateway"}, "gateway": {"reload": {"failure_pct": 0}}}
    assert "gateway.reload.admin_sse_disconnect_pct" in hard_failures(incomplete)
    assert hard_failures({"gateway": {"reload": {"failure_pct": float("nan")}}})


def test_cli_reports_and_redline(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    baseline = tmp_path / "baseline.json"
    data = tmp_path / "run.json"
    md = tmp_path / "run.md"
    monkeypatch.setattr(run.logging, "disable", lambda *args: None)
    monkeypatch.setitem(run.PERF, "gateway", lambda _: {"reload": {"admin_sse_disconnect_pct": 100}})
    args = ["--suite", "gateway", "--verbose"]
    assert run.main([*args, "--save-baseline", str(baseline)]) == 0
    assert run.main([*args, "--fail-on-redline"]) == 1
    # A failing baseline must not mask a current violation.
    assert run.main([*args, "--compare", str(baseline), "--fail-on-regression",
                     "--output", str(data), "--markdown", str(md)]) == 1
    assert "gateway.reload.admin_sse_disconnect_pct" in md.read_text(encoding="utf-8")
    assert json.loads(data.read_text(encoding="utf-8"))["meta"]["suite"] == "gateway"
    with pytest.raises(SystemExit):
        run.main([*args, "--samples", "6", "--compare", str(baseline)])
    with pytest.raises(SystemExit):
        run.main(["--suite", "auth", "--compare", str(baseline)])


@pytest.mark.parametrize(("suite", "before", "after", "expected"), [
    ("gateway", {"gateway": {"direct": {"p95_ms": 10}}}, {"gateway": {"direct": {}}}, 1),
    ("all", {"gateway": {"direct": {"p95_ms": 10}}}, {"gateway": {}}, 1),
    ("gateway", {"auth": {"validation": {"p99_ms": 1}}}, {"gateway": {}}, 0),
    ("all", {"soak": {"idle_rss_mib": 10}}, {"tools": {}}, 0),
    ("soak", {"soak": {"idle_rss_mib": 10}}, {"soak": {}}, 1),
    ("tools", {"tools": {"process": {"pwsh": {"p95_ms": 8}}}},
     {"tools": {"process": {"pwsh": {"skipped": "not installed"}}}}, 0),
    ("tools", {"tools": {"process": {"pwsh": {"p95_ms": 8}}}},
     {"tools": {"process": {"pwsh": {}}}}, 1),
    ("tools", {"tools": {"process": {"stop_ms": 8}}},
     {"tools": {"process": {"skipped": "unsupported platform"}}}, 0),
])
def test_cli_removed_metric_scope(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                  suite: str, before: dict, after: dict, expected: int) -> None:
    baseline = tmp_path / "metrics.json"
    baseline.write_text(json.dumps(before), encoding="utf-8")
    # Partial synthetic reports isolate the diff path from the independent hard gates.
    monkeypatch.setattr(run, "run_all", lambda *_: after)
    args = ["--suite", suite, "--compare", str(baseline), "--verbose"]
    assert run.main([*args, "--fail-on-redline"]) == 0
    assert run.main([*args, "--fail-on-regression"]) == expected


def test_synthetic_tools_and_process_cleanup() -> None:
    result = run_tools_suite(SMOKE)
    assert not hard_failures({"tools": result}), result
    assert result["fs"]["search"]["scanned"] == SMOKE.files
    assert result["binary"]["chunks"] == 2
    assert result["binary"]["hash_read_ratio"] >= 0
    assert result["media"]["jpeg_bytes"] > 0
    assert result["binary"]["mock_peak_bytes"] > 0
    assert result["media"]["mock_image_ms"] > 0
    if sys.platform != "win32":
        assert "skipped" in result["process"]
        return
    assert result["process"]["observed_children"] > 0
    assert result["process"]["ring_lines"] == 500
    assert result["process"]["drop_count_error"] == result["process"]["residual_processes"] == 0


def test_both_codemode_entry_points_and_cleanup() -> None:
    result = run_codemode_suite(SMOKE)
    assert not hard_failures({"codemode": result}), result
    assert result["cleanup"]["residual_processes"] == result["cleanup"]["residual_temp_dirs"] == 0
    assert result["readonly"]["p50_ms"] > 0 and result["generic"]["p50_ms"] > 0
    assert result["workflow"]["regular_turns"] == 8
    assert result["workflow"]["script_turns"] == 1
    assert result["workflow"]["tokens_saved_pct"] > 0


def test_synthetic_auth_invariants() -> None:
    result = run_auth_suite(SMOKE)
    assert not hard_failures({"auth": result}), result
    assert result["sessions"]["outside_grace_revoked_pct"] == 100
    assert result["sessions"]["concurrent_success_pct"] == 100
    assert result["sessions"]["cap_revoked_pct"] == 100
    assert result["persistence"]["tickets_in_memory"] == SMOKE.clients
    assert result["limiter"]["excess_keys"] == 0
    assert "access_token" not in json.dumps(result)


def test_short_soak_resource_accounting() -> None:
    assert _slope([(0, 1), (1000, 5), (2000, 9)]) == pytest.approx(4)
    result = run_soak_suite(SMOKE)
    assert result["operations"] == SMOKE.operations
    assert result["rotation_files"] == 3
    assert result["reloads"] == 1
    assert result["component_writes"] > 0
    assert result["audit_bytes"] > 0
    assert result["residual_workers"] == result["residual_temp_files"] == result["ready_files"] == 0
    assert not hard_failures({"soak": result})


def test_isolated_reload_redlines() -> None:
    data = run_gateway_suite(SMOKE)
    checks = {"gateway": data}
    metrics = flatten_metrics(checks)
    assert data["switches"][0]["audit_events"] > 0
    assert data["reload"]["requests"] > 0
    assert data["reload"]["failure_pct"] == 0
    assert data["reload"]["residual_workers"] == data["reload"]["ready_files"] == 0
    assert metrics["gateway.reload.admin_sse_disconnect_pct"] == 0, data["switches"]
    assert not hard_failures(checks)
