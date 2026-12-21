"""Local synthetic benchmarks with optional measured-baseline comparison.

Examples:
    python -m benchmarks.run
    python -m benchmarks.run --suite security
    python -m benchmarks.run --save-baseline benchmarks/baseline.json
    python -m benchmarks.run --compare benchmarks/baseline.json --markdown benchmarks/report.md
"""

from __future__ import annotations

import argparse
import logging
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Any

from ._perf import Workload
from .bench_agent_protocol import run_agent_protocol_suite
from .bench_auth import run_auth_suite
from .bench_codemode import run_codemode_suite
from .bench_gateway import run_gateway_suite
from .bench_sandbox import run_sandbox_suite
from .bench_security import run_security_suite
from .bench_soak import run_soak_suite
from .bench_tools import run_tools_suite
from .harness import (
    build_metadata,
    compare_reports,
    format_summary_markdown,
    hard_failures,
    load_report,
    save_report,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


PERF = {
    "tools": run_tools_suite, "codemode": run_codemode_suite, "gateway": run_gateway_suite,
    "auth": run_auth_suite, "soak": run_soak_suite, "sandbox": run_sandbox_suite,
}


def run_all(suite: str = "all", workload: Workload | None = None) -> dict[str, Any]:
    if suite not in {"all", "security", "agent", *PERF}:
        raise ValueError(f"unknown suite: {suite}")
    cfg = workload or Workload()
    report: dict[str, Any] = {"meta": {**build_metadata(REPO_ROOT), "suite": suite, "workload": asdict(cfg)}}
    if suite in {"all", "security"}:
        report["security"] = run_security_suite()
    if suite in {"all", "agent"}:
        report["agent"] = run_agent_protocol_suite()
    for name, run in PERF.items():
        if name == suite or (suite == "all" and name not in {"soak", "sandbox"}):
            report[name] = run(cfg)
    return report


def _optional_probe_skipped(report: dict[str, Any], key: str) -> bool:
    if key.startswith("tools.process."):
        process = report.get("tools", {}).get("process", {})
        probe = key.split(".")[2]
        return bool(process.get("skipped") or (
            probe in {"bash", "pwsh"} and process.get(probe, {}).get("skipped")))
    if key in {"soak.idle_handles", "soak.handles_slope"} and sys.platform != "win32":
        # Unsupported handle counters are explicitly null, not silently omitted.
        return report.get("soak", {}).get(key.split(".")[1], 0) is None
    return False


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run isolated Gemini PC Control benchmarks")
    parser.add_argument("--suite", choices=("all", "security", "agent", *PERF), default="all",
                        help="all = short suites; soak is always opt-in")
    parser.add_argument("--samples", type=int, default=3, help="iterations per short probe (1..100)")
    parser.add_argument("--files", type=int, default=48, help="synthetic source tree size (1..5000)")
    parser.add_argument("--transfer-mib", type=int, default=1, help="synthetic binary size (1..50 MiB)")
    parser.add_argument("--output-lines", type=int, default=1600, help="bounded task output (1..50000)")
    parser.add_argument("--clients", type=int, default=4, help="synthetic store clients (1..64)")
    parser.add_argument("--operations", type=int, default=None, help="soak only: 4..10000, default 100")
    parser.add_argument("--reloads", type=int, default=1, help="isolated worker switches (1..10)")
    parser.add_argument("--fail-on-redline", action="store_true", help="exit 1 on hard invariants without timing noise")
    parser.add_argument("--save-baseline", type=Path, default=None, help="Write JSON report as a baseline file")
    parser.add_argument("--output", type=Path, default=None, help="Write raw JSON report to path")
    parser.add_argument("--compare", type=Path, default=None, help="Compare against an existing baseline JSON")
    parser.add_argument("--markdown", type=Path, default=None, help="Write Markdown report to path")
    parser.add_argument("--fail-on-regression", action="store_true", help="Exit 1 if any metric regressed vs baseline")
    parser.add_argument("--verbose", action="store_true", help="Show server/HTTP INFO logs during benchmark run")
    args = parser.parse_args(argv)

    if args.operations is not None and args.suite != "soak":
        parser.error("--operations requires --suite soak")
    try:
        cfg = Workload(samples=args.samples, files=args.files, transfer_mib=args.transfer_mib,
                       operations=args.operations if args.operations is not None else 100,
                       reloads=args.reloads, output_lines=args.output_lines, clients=args.clients)
    except ValueError as exc:
        parser.error(str(exc))
    if args.suite == "soak" and cfg.operations < max(4, cfg.reloads + 1):
        parser.error("--operations must be >= 4 and exceed --reloads")
    if args.fail_on_regression and args.compare is None:
        parser.error("--fail-on-regression requires --compare")
    baseline = load_report(args.compare) if args.compare is not None else None
    if baseline is not None:
        # Keep compatibility with the original two-suite baseline (no workload).
        old_meta = baseline.get("meta", {})
        old_suite = old_meta.get("suite")
        if old_suite and old_suite != args.suite and not (old_suite == "all" and args.suite != "soak"):
            parser.error("baseline suite differs; choose a matching baseline")
        old_cfg = old_meta.get("workload")
        if old_cfg is not None and old_cfg != asdict(cfg):
            parser.error("baseline workload differs; compare identical inputs")

    if not args.verbose:
        logging.disable(logging.WARNING)
        for name in ("uvicorn", "uvicorn.error", "uvicorn.access", "httpx", "mcp", "src"):
            logging.getLogger(name).setLevel(logging.CRITICAL)

    report = run_all(args.suite, cfg)

    if args.save_baseline is not None:
        save_report(report, args.save_baseline)
    if args.output is not None:
        save_report(report, args.output)

    diffs = None
    if baseline is not None:
        selected = ({"security", "agent", *PERF} - {"soak"}) if args.suite == "all" else {args.suite}
        diffs = [d for d in compare_reports(baseline, report) if d.key.partition(".")[0] in selected]

    md = format_summary_markdown(report, diffs=diffs)
    if args.markdown is not None:
        args.markdown.parent.mkdir(parents=True, exist_ok=True)
        args.markdown.write_text(md, encoding="utf-8")

    # Ensure UTF-8 output on Windows consoles
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    print(md)

    if (args.fail_on_redline or args.fail_on_regression) and hard_failures(report):
        return 1
    if args.fail_on_regression and diffs is not None:
        if any(d.status == "REGRESSED" or (d.status == "REMOVED" and not _optional_probe_skipped(report, d.key))
               for d in diffs):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
