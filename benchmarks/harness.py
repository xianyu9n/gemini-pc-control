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
