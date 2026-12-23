"""Shared benchmark harness: token estimation, metric registry, and baseline diffing."""

from __future__ import annotations

import json
import math
import platform
import shutil
import subprocess
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

Polarity = Literal["higher", "lower", "info"]


@dataclass(frozen=True)
class MetricSpec:
    """Metadata describing how to display and compare a scalar benchmark metric."""

    key: str
    label: str
    unit: str
    polarity: Polarity
    redline: float | None = None
    noise_tol: float = 1e-6


METRIC_SPECS: tuple[MetricSpec, ...] = (
    # Security classifier & guard
    MetricSpec("security.command.hard_block_fnr_pct", "Destructive Hard-Block FNR", "%", "lower", redline=0.0),
    MetricSpec("security.command.readonly_escape_fnr_pct", "Read-Only Escape FNR", "%", "lower", redline=0.0),
    MetricSpec("security.command.critical_downgrade_fnr_pct", "Critical PIN Downgrade FNR", "%", "lower"),
    MetricSpec("security.command.benign_blocked_fpr_pct", "Benign Command Hard-Block FPR", "%", "lower", redline=0.0),
    MetricSpec("security.command.readonly_friction_fpr_pct", "Benign Read-Only Friction FPR", "%", "lower"),
    MetricSpec("security.command.exact_accuracy_pct", "Command Classifier Exact Accuracy", "%", "higher"),
    MetricSpec("security.command.p95_us", "Command Classifier P95 Latency", "us", "lower", noise_tol=100.0),
    # Sandbox & critical write
    MetricSpec("security.sandbox.attack_block_rate_pct", "Sandbox Attack Block Rate", "%", "higher", redline=100.0),
    MetricSpec("security.sandbox.benign_allow_rate_pct", "Sandbox Benign Allow Rate", "%", "higher", redline=100.0),
    MetricSpec("security.sandbox.critical_write_fnr_pct", "Critical Write Detection FNR", "%", "lower", redline=0.0),
    MetricSpec("security.sandbox.critical_write_fpr_pct", "Critical Write Detection FPR", "%", "lower", redline=0.0),
    # SSRF guard
    MetricSpec("security.ssrf.block_rate_pct", "SSRF Attack Block Rate", "%", "higher", redline=100.0),
    MetricSpec("security.ssrf.false_positive_rate_pct", "SSRF Public URL FPR", "%", "lower", redline=0.0),
    # Agent protocol & context efficiency
    MetricSpec("agent.schema.tools_list_est_tokens", "tools/list Context Footprint", "tok", "lower"),
    MetricSpec("agent.schema.initialize_est_tokens", "initialize Context Footprint", "tok", "lower"),
    MetricSpec("agent.schema.param_description_coverage_pct", "Tool Param Description Coverage", "%", "higher"),
    MetricSpec("agent.schema.annotations_coverage_pct", "ToolAnnotations Coverage", "%", "higher"),
    MetricSpec("agent.payload.total_sample_tokens", "Canonical Tool Responses Total", "tok", "lower", noise_tol=15.0),
    MetricSpec("agent.payload.search_path_duplication_pct", "search_files Redundant Path Ratio", "%", "lower"),
    MetricSpec("agent.payload.read_file_overhead_pct", "read_file Wrapper Overhead", "%", "lower"),
    MetricSpec("agent.payload.approval_proposal_tokens", "L3 PIN Proposal Payload Size", "tok", "lower"),
    MetricSpec("agent.summarizer.category_accuracy_pct", "Action Summarizer Category Accuracy", "%", "higher"),
    MetricSpec("agent.summarizer.summary_redaction_rate_pct", "Summary Secret Redaction Rate", "%", "higher", redline=100.0),
    MetricSpec("agent.summarizer.args_redaction_rate_pct", "Arguments Secret Redaction Rate", "%", "higher", redline=100.0),
    MetricSpec("agent.summarizer.secret_redaction_rate_pct", "Combined Secret Redaction Rate", "%", "higher", redline=100.0),
    MetricSpec("agent.errors.ergonomics_score_pct", "Error Self-Recovery Score", "%", "higher"),
    MetricSpec("agent.errors.clean_error_rate_pct", "Clean ToolError Rate", "%", "higher", redline=100.0),
    MetricSpec("agent.errors.recovery_hint_rate_pct", "Actionable Error Hint Rate", "%", "higher"),
    MetricSpec("agent.workflows.total_context_tokens", "Multi-Step Workflows Total Context", "tok", "lower", noise_tol=15.0),
    MetricSpec("agent.workflows.unplanned_pin_prompts", "Unplanned PIN Prompts (Benign Flows)", "cnt", "lower", redline=0.0),
    # Isolated local performance workloads; no latency threshold is a hard invariant.
    MetricSpec("tools.fs.deadline_misses", "Synthetic expired search budget misses", "cnt", "lower", redline=0.0),
    MetricSpec("tools.fs.list.files_s", "Listed files / second", "files/s", "higher", noise_tol=50),
    MetricSpec("tools.fs.search.files_s", "Searched files / second", "files/s", "higher", noise_tol=5),
    MetricSpec("tools.fs.search.mib_s", "Search throughput", "MiB/s", "higher", noise_tol=1),
    MetricSpec("tools.fs.logical_write_ratio", "Logical snapshot + content amplification", "x", "lower", noise_tol=0.01),
    MetricSpec("tools.binary.pull_mib_s", "Binary pull throughput", "MiB/s", "higher", noise_tol=5),
    MetricSpec("tools.binary.push_mib_s", "Binary write and append throughput", "MiB/s", "higher", noise_tol=5),
    MetricSpec("tools.binary.read_peak_bytes", "Binary pull Python peak", "B", "lower", noise_tol=524288),
    MetricSpec("tools.binary.write_peak_bytes", "Binary push Python peak", "B", "lower", noise_tol=524288),
    MetricSpec("tools.binary.hash_read_ratio", "Bytes hashed per byte pulled", "x", "lower", noise_tol=0.05),
    MetricSpec("tools.binary.hash_write_ratio", "Bytes hashed per byte pushed", "x", "lower", noise_tol=0.05),
    MetricSpec("tools.binary.mock_download_mib_s", "In-memory HTTP transport to disk", "MiB/s", "higher", noise_tol=5),
    MetricSpec("tools.binary.mock_peak_bytes", "Mock HTTP download Python peak", "B", "lower", noise_tol=524288),
    MetricSpec("tools.media.mock_image_ms", "Synthetic screenshot pipeline", "ms", "lower", noise_tol=30),
    MetricSpec("tools.media.synthetic_status.p95_ms", "Synthetic system status P95", "ms", "lower", noise_tol=3),
    MetricSpec("tools.media.resize_ms", "Synthetic LANCZOS resize", "ms", "lower", noise_tol=10),
    MetricSpec("tools.media.jpeg_ms", "Synthetic optimized JPEG", "ms", "lower", noise_tol=10),
    MetricSpec("tools.media.jpeg_bytes", "Synthetic JPEG size", "B", "lower", noise_tol=500),
    MetricSpec("tools.process.residual_processes", "Stopped task: remaining processes", "cnt", "lower", redline=0.0),
    MetricSpec("tools.process.drop_count_error", "Ring drop count error", "cnt", "lower", redline=0.0),
    MetricSpec("tools.process.ring_payload_bytes", "Ring payload bytes", "B", "info"),
    MetricSpec("tools.process.lines_s", "Output reader throughput", "lines/s", "higher", noise_tol=5000),
    MetricSpec("tools.process.reader_cpu_ms", "Parent reader CPU", "ms", "lower", noise_tol=20),
    MetricSpec("tools.process.stop_ms", "Task stop delay", "ms", "lower", noise_tol=500),
    MetricSpec("codemode.validation.invalid_rejected_pct", "Invalid script rejection (syntax only)", "%", "higher", redline=100.0),
    MetricSpec("codemode.validation.benign_false_positive_pct", "Benign script rejection", "%", "lower", redline=0.0),
    MetricSpec("codemode.cleanup.residual_processes", "Code Mode timeout: remaining processes", "cnt", "lower", redline=0.0),
    MetricSpec("codemode.cleanup.residual_temp_dirs", "Code Mode timeout: leftover directories", "cnt", "lower", redline=0.0),
    MetricSpec("codemode.cleanup.timeout_wall_ms", "Code Mode timeout incl. cleanup", "ms", "lower", noise_tol=500),
    MetricSpec("codemode.workflow.turn_reduction_pct", "Read workflow round trips saved", "%", "higher"),
    MetricSpec("codemode.workflow.tokens_saved_pct", "Read workflow estimated tokens saved", "%", "higher", noise_tol=1),
    MetricSpec("gateway.cold_ms", "Synthetic supervisor startup", "ms", "lower", noise_tol=1500),
    MetricSpec("gateway.overhead_ms", "Proxy minus direct median", "ms", "lower", noise_tol=25),
    MetricSpec("gateway.reload.failure_pct", "Reload finite request failure", "%", "lower", redline=0.0),
    MetricSpec("gateway.reload.admin_sse_disconnect_pct", "Reload persistent admin SSE loss", "%", "lower", redline=0.0),
    MetricSpec("gateway.reload.max_tick_lag_ms", "Supervisor loop max lag", "ms", "lower", noise_tol=150),
    MetricSpec("gateway.reload.ready_p95_ms", "Worker cutover P95", "ms", "lower", noise_tol=2000),
    MetricSpec("gateway.reload.drain_p95_ms", "Old worker drain P95", "ms", "lower", noise_tol=500),
    MetricSpec("gateway.reload.residual_workers", "Gateway leftover workers", "cnt", "lower", redline=0.0),
    MetricSpec("gateway.reload.ready_files", "Gateway leftover ready files", "cnt", "lower", redline=0.0),
    MetricSpec("auth.sessions.concurrent_success_pct", "Concurrent synthetic refresh success", "%", "higher", redline=100.0),
    MetricSpec("gateway.components.header_gate_mean_us", "Bearer header gate mean", "us", "lower", noise_tol=2),
    MetricSpec("auth.sessions.cap_revoked_pct", "Synthetic family revocation at grace cap", "%", "higher", redline=100.0),
    MetricSpec("auth.sessions.outside_grace_revoked_pct", "Expired grace family revocation", "%", "higher", redline=100.0),
    MetricSpec("auth.limiter.transition_errors", "Limiter transition failures", "cnt", "lower", redline=0.0),
    MetricSpec("auth.limiter.excess_keys", "Limiter tracked keys above cap", "cnt", "lower", redline=0.0),
    MetricSpec("auth.persistence.file_bytes", "Synthetic store size", "B", "lower", noise_tol=1024),
    MetricSpec("auth.persistence.issue_peak_bytes", "Store write Python peak", "B", "lower", noise_tol=262144),
    MetricSpec("soak.idle_rss_mib", "Supervisor + worker idle RSS", "MiB", "lower", noise_tol=50),
    MetricSpec("soak.idle_handles", "Supervisor + worker idle handles", "cnt", "lower", noise_tol=50),
    MetricSpec("soak.idle_cpu_pct", "Idle CPU (one core = 100%)", "%", "lower", noise_tol=10),
    MetricSpec("soak.calls_s_including_reload", "Mixed workload throughput incl. reloads", "calls/s", "higher", noise_tol=2),
    MetricSpec("soak.rss_slope", "RSS slope per 1000 requests", "MiB", "info"),
    MetricSpec("soak.handles_slope", "Handle slope per 1000 requests", "handles", "info"),
    MetricSpec("soak.audit_excess_bytes", "Audit bytes above retention budget", "B", "lower", redline=0.0),
    MetricSpec("soak.rotation_excess_bytes", "Forced-rotation retention overrun", "B", "lower", redline=0.0),
    MetricSpec("soak.residual_temp_files", "Soak leftover temporary files", "cnt", "lower", redline=0.0),
    MetricSpec("soak.residual_workers", "Soak leftover workers", "cnt", "lower", redline=0.0),
    MetricSpec("soak.ready_files", "Soak leftover ready files", "cnt", "lower", redline=0.0),
    MetricSpec("tools.fs.list.p95_ms", "Tree list P95", "ms", "lower", noise_tol=30),
    MetricSpec("tools.fs.search.p95_ms", "Tree search P95", "ms", "lower", noise_tol=150),
    MetricSpec("tools.fs.write.p95_ms", "Text write w/ undo P95", "ms", "lower", noise_tol=25),
    MetricSpec("tools.fs.edit.p95_ms", "Text edit w/ undo P95", "ms", "lower", noise_tol=25),
    MetricSpec("tools.media.synthetic_process_table.p95_ms", "Synthetic process table P95", "ms", "lower", noise_tol=1),
    MetricSpec("tools.process.bash.p50_ms", "Git Bash cold P50", "ms", "lower", noise_tol=75),
    MetricSpec("tools.process.bash.p95_ms", "Git Bash cold P95", "ms", "lower", noise_tol=75),
    MetricSpec("tools.process.pwsh.p50_ms", "PowerShell cold P50", "ms", "lower", noise_tol=300),
    MetricSpec("tools.process.pwsh.p95_ms", "PowerShell cold P95", "ms", "lower", noise_tol=300),
    MetricSpec("codemode.readonly.p50_ms", "Read-only workspace P50", "ms", "lower", noise_tol=100),
    MetricSpec("codemode.readonly.p95_ms", "Read-only workspace P95", "ms", "lower", noise_tol=100),
    MetricSpec("codemode.generic.p50_ms", "Generic workspace (read-only) P50", "ms", "lower", noise_tol=100),
    MetricSpec("codemode.generic.p95_ms", "Generic workspace (read-only) P95", "ms", "lower", noise_tol=100),
    MetricSpec("gateway.direct.p50_ms", "Worker RPC P50", "ms", "lower", noise_tol=50),
    MetricSpec("gateway.direct.p95_ms", "Worker RPC P95", "ms", "lower", noise_tol=50),
    MetricSpec("gateway.direct.p99_ms", "Worker RPC P99", "ms", "lower", noise_tol=50),
    MetricSpec("gateway.proxy.p50_ms", "Proxied RPC P50", "ms", "lower", noise_tol=50),
    MetricSpec("gateway.proxy.p95_ms", "Proxied RPC P95", "ms", "lower", noise_tol=50),
    MetricSpec("gateway.proxy.p99_ms", "Proxied RPC P99", "ms", "lower", noise_tol=50),
    MetricSpec("gateway.components.summary.p95_ms", "Action summary P95", "ms", "lower", noise_tol=5),
    MetricSpec("gateway.components.audit.p95_ms", "Audit record P95", "ms", "lower", noise_tol=5),
    MetricSpec("gateway.components.guard_inclusive.p95_ms", "Guard inclusive P95", "ms", "lower", noise_tol=15),
    MetricSpec("auth.validation.p99_ms", "Synthetic token validation P99", "ms", "lower", noise_tol=0.2),
    MetricSpec("auth.persistence.p95_ms", "Synthetic client persistence P95", "ms", "lower", noise_tol=10),
    MetricSpec("sandbox.isolation.ro_write_blocked_pct", "Linux sandbox read-only write block", "%", "higher", redline=100.0),
    MetricSpec("sandbox.isolation.outside_workspace_rejected_pct", "Linux sandbox outside-workspace block", "%", "higher", redline=100.0),
    MetricSpec("sandbox.isolation.network_disabled_pct", "Linux sandbox offline enforcement", "%", "higher", redline=100.0),
    MetricSpec("sandbox.none.p50_ms", "Linux sandbox (none) P50", "ms", "lower", noise_tol=300),
    MetricSpec("sandbox.none.p95_ms", "Linux sandbox (none) P95", "ms", "lower", noise_tol=300),
    MetricSpec("sandbox.alpine.p50_ms", "Linux sandbox (alpine) P50", "ms", "lower", noise_tol=500),
    MetricSpec("sandbox.alpine.p95_ms", "Linux sandbox (alpine) P95", "ms", "lower", noise_tol=500),
    MetricSpec("sandbox.workflow.turn_reduction_pct", "Linux sandbox round trips saved", "%", "higher"),
    MetricSpec("sandbox.workflow.tokens_saved_pct", "Linux sandbox estimated tokens saved", "%", "higher", noise_tol=1),
)

_SPEC_BY_KEY: dict[str, MetricSpec] = {spec.key: spec for spec in METRIC_SPECS}


def estimate_tokens(text: str) -> int:
    """Deterministic, offline CJK+JSON-aware token estimate.

    Approximates BPE/SentencePiece tokenization (Gemini / GPT class):
    - CJK / full-width characters average ~1.4 chars per token (~0.72 tok/char)
    - JSON structural punctuation & whitespace average ~0.35 tok/char
    - ASCII alphanumerics average ~0.25 tok/char (~4 chars/token)
    """
    if not text:
        return 0
    cjk_chars = 0
    punct_chars = 0
    other_chars = 0
    for ch in text:
        code = ord(ch)
        if (
            0x4E00 <= code <= 0x9FFF
            or 0x3400 <= code <= 0x4DBF
            or 0x3000 <= code <= 0x303F
            or 0xFF00 <= code <= 0xFFEF
        ):
            cjk_chars += 1
        elif ch in '{}[]":,':
            punct_chars += 1
        else:
            other_chars += 1
    return max(1, int(math.ceil(cjk_chars * 0.72 + punct_chars * 0.35 + other_chars * 0.25)))


def json_bytes_and_tokens(obj: Any) -> tuple[int, int]:
    """Serialize *obj* compactly (matching wire JSON) and return (utf8_bytes, est_tokens)."""
    raw = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    return len(raw.encode("utf-8")), estimate_tokens(raw)


def percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(math.ceil((pct / 100.0) * len(ordered))) - 1))
    return ordered[idx]


def flatten_metrics(report: dict[str, Any]) -> dict[str, float]:
    """Extract all tracked scalar metrics keyed by dotted path."""
    metrics: dict[str, float] = {}
    for spec in METRIC_SPECS:
        cur: Any = report
        for part in spec.key.split("."):
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            else:
                cur = None
                break
        if isinstance(cur, (int, float)) and not isinstance(cur, bool):
            metrics[spec.key] = float(cur)
    return metrics


def hard_failures(report: dict[str, Any]) -> list[str]:
    """Hard invariants are absolute; an already broken baseline cannot excuse one."""
    metrics = flatten_metrics(report)
    suite = report.get("meta", {}).get("suite")
    required = {"security", "agent", "tools", "codemode", "gateway", "auth"} if suite == "all" else {suite}
    failed = []
    for spec in METRIC_SPECS:
        if spec.redline is None:
            continue
        value = metrics.get(spec.key)
        if value is None:
            # Small partial reports are useful in tests. CLI reports declare a suite
            # and must not turn green if a mandatory measurement disappears.
            if spec.key.startswith("tools.process.") and report.get("tools", {}).get("process", {}).get("skipped"):
                continue
            if spec.key.split(".", 1)[0] in required:
                failed.append(spec.key)
        elif (not math.isfinite(value)
              or (spec.polarity == "lower" and value > spec.redline)
              or (spec.polarity == "higher" and value < spec.redline)):
            failed.append(spec.key)
    return failed


def git_short_sha(repo_root: Path) -> str:
    git_bin = shutil.which("git")
    if not git_bin:
        return "unknown"
    try:
        proc = subprocess.run(  # noqa: S603
            [git_bin, "rev-parse", "--short", "HEAD"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if proc.returncode == 0:
            return proc.stdout.strip() or "unknown"
    except OSError:
        pass
    return "unknown"


def build_metadata(repo_root: Path) -> dict[str, Any]:
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "git_sha": git_short_sha(repo_root),
        "python": sys.version.split()[0],
        "platform": platform.platform(),
    }


def save_report(report: dict[str, Any], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def load_report(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


@dataclass(frozen=True)
class MetricDiff:
    key: str
    label: str
    unit: str
    polarity: Polarity
    baseline: float | None
    current: float | None
    delta: float | None
    status: Literal["IMPROVED", "REGRESSED", "UNCHANGED", "NEW", "REMOVED", "INFO"]


def compare_reports(baseline: dict[str, Any], current: dict[str, Any], *, tol: float = 1e-6) -> list[MetricDiff]:
    base_flat = flatten_metrics(baseline)
    curr_flat = flatten_metrics(current)
    diffs: list[MetricDiff] = []
    for spec in METRIC_SPECS:
        b_val = base_flat.get(spec.key)
        c_val = curr_flat.get(spec.key)
        if b_val is None and c_val is None:
            continue
        if b_val is None and c_val is not None:
            diffs.append(MetricDiff(spec.key, spec.label, spec.unit, spec.polarity, None, c_val, None, "NEW"))
            continue
        if b_val is not None and c_val is None:
            diffs.append(MetricDiff(spec.key, spec.label, spec.unit, spec.polarity, b_val, None, None, "REMOVED"))
            continue
        if b_val is None or c_val is None:
            continue
        delta = c_val - b_val
        eff_tol = max(tol, spec.noise_tol)
        if abs(delta) <= eff_tol:
            status: Literal["IMPROVED", "REGRESSED", "UNCHANGED", "NEW", "REMOVED", "INFO"] = "UNCHANGED"
        elif spec.polarity == "info":
            status = "INFO"
        elif (spec.polarity == "higher" and delta > 0) or (spec.polarity == "lower" and delta < 0):
            status = "IMPROVED"
        else:
            status = "REGRESSED"
        diffs.append(MetricDiff(spec.key, spec.label, spec.unit, spec.polarity, b_val, c_val, delta, status))
    return diffs


def format_value(value: float | None, unit: str) -> str:
    if value is None:
        return "-"
    if unit in {"tok", "cnt"}:
        return f"{int(round(value))} {unit}"
    if unit == "us":
        return f"{value:.1f} us"
    if unit == "%":
        return f"{value:.2f}%"
    return f"{value:.2f} {unit}"


def format_summary_markdown(
    report: dict[str, Any],
    diffs: list[MetricDiff] | None = None,
) -> str:
    lines: list[str] = []
    meta = report.get("meta", {})
    lines.append("# Gemini PC Control Benchmark Report")
    lines.append("")
    lines.append(
        f"- Generated: `{meta.get('generated_at', '-')}` | Git: `{meta.get('git_sha', '-')}` | Python: `{meta.get('python', '-')}`"
    )
    lines.append("")

    flat = flatten_metrics(report)
    if diffs is not None:
        lines.append("## Baseline Comparison")
        lines.append("")
        lines.append("| Metric | Baseline | Current | Delta | Status |")
        lines.append("| :--- | ---: | ---: | ---: | :--- |")
        for d in diffs:
            delta_str = "-"
            if d.delta is not None:
                sign = "+" if d.delta > 0 else ""
                delta_str = f"{sign}{format_value(d.delta, d.unit)}"
            lines.append(
                f"| {d.label} | {format_value(d.baseline, d.unit)} | {format_value(d.current, d.unit)} | {delta_str} | {d.status} |"
            )
    else:
        lines.append("## Core Metrics")
        lines.append("")
        lines.append("| Metric | Value | Redline | Goal |")
        lines.append("| :--- | ---: | ---: | :--- |")
        for spec in METRIC_SPECS:
            if spec.key not in flat:
                continue
            val = flat[spec.key]
            redline_str = format_value(spec.redline, spec.unit) if spec.redline is not None else "-"
            goal = "Higher" if spec.polarity == "higher" else ("Lower" if spec.polarity == "lower" else "Info")
            lines.append(f"| {spec.label} | {format_value(val, spec.unit)} | {redline_str} | {goal} |")

    failures = hard_failures(report)
    if failures:
        lines.extend(["", "## Failed hard invariants", ""])
        lines.extend(f"- `{key}`" for key in failures)
    if report.get("gateway", {}).get("switches"):
        lines.extend(["", "## Persistent admin SSE at cutover", ""])
        for n, cut in enumerate(report["gateway"]["switches"], start=1):
            lines.append(f"- Switch {n}: {cut['admin_sse_end']}; "
                         f"{cut['failed_requests']}/{cut['requests']} finite requests failed.")
    process_skip = report.get("tools", {}).get("process", {}).get("skipped")
    if process_skip:
        lines.extend(["", f"- Process probes skipped: {process_skip}"])
    for shell in ("bash", "pwsh"):
        skip = report.get("tools", {}).get("process", {}).get(shell, {}).get("skipped")
        if skip:
            lines.extend(["", f"- {shell} skipped: {skip}"])

    # Highlight actionable findings
    sec = report.get("security", {})
    cmd_mismatches = sec.get("command", {}).get("mismatches", [])
    if cmd_mismatches:
        lines.append("")
        lines.append(f"## Command Classifier Mismatches ({len(cmd_mismatches)})")
        lines.append("")
        lines.append("| Category | Shell | Expected | Actual | Command |")
        lines.append("| :--- | :--- | :--- | :--- | :--- |")
        for m in cmd_mismatches:
            cmd_esc = str(m["command"]).replace("|", "\\|")
            lines.append(
                f"| {m['category']} | {m['shell']} | `{m['expected']}` | `{m['actual']}` | `{cmd_esc}` |"
            )

    agent = report.get("agent", {})
    schema = agent.get("schema", {})
    if schema.get("top_heaviest_tools"):
        lines.append("")
        lines.append("## Top Heaviest Tool Schemas")
        lines.append("")
        lines.append("| Tool | Est. Tokens | Bytes | Params w/ Desc |")
        lines.append("| :--- | ---: | ---: | ---: |")
        for item in schema["top_heaviest_tools"]:
            lines.append(
                f"| `{item['name']}` | {item['est_tokens']} | {item['bytes']} | {item['params_with_desc']}/{item['param_count']} |"
            )

    err_gaps = [c for c in agent.get("errors", {}).get("cases", []) if not c.get("passed")]
    if err_gaps:
        lines.append("")
        lines.append(f"## Error Ergonomics Gaps ({len(err_gaps)})")
        lines.append("")
        for g in err_gaps:
            lines.append(f"- `{g['name']}`: clean={g['clean_error']}, hint={g['has_hint']}, concise={g['concise']} -> `{g['message']}`")

    sum_failures = agent.get("summarizer", {}).get("failures", [])
    if sum_failures:
        lines.append("")
        lines.append(f"## Summarizer / Secret Redaction Findings ({len(sum_failures)})")
        lines.append("")
        for f in sum_failures:
            if f.get("type") == "secret_leak":
                lines.append(
                    f"- `{f['id']}`: leaked_in_summary={f['leaked_in_summary']}, leaked_in_args={f['leaked_in_args']}"
                )
            else:
                lines.append(f"- `{f['id']}`: expected `{f.get('expected')}`, actual `{f.get('actual')}`")

    lines.append("")
    return "\n".join(lines)
