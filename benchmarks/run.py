"""CLI entrypoint to run security and agent-protocol benchmarks with baseline comparison.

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
from pathlib import Path
from typing import Any

from .bench_agent_protocol import run_agent_protocol_suite
from .bench_security import run_security_suite
from .harness import (
    build_metadata,
    compare_reports,
    format_summary_markdown,
    load_report,
    save_report,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def run_all(suite: str = "all") -> dict[str, Any]:
    report: dict[str, Any] = {"meta": build_metadata(REPO_ROOT)}
    if suite in {"all", "security"}:
        report["security"] = run_security_suite()
    if suite in {"all", "agent"}:
        report["agent"] = run_agent_protocol_suite()
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run gemini-pc-control security & agent protocol benchmarks")
    parser.add_argument("--suite", choices=("all", "security", "agent"), default="all")
    parser.add_argument("--save-baseline", type=Path, default=None, help="Write JSON report as a baseline file")
    parser.add_argument("--output", type=Path, default=None, help="Write raw JSON report to path")
    parser.add_argument("--compare", type=Path, default=None, help="Compare against an existing baseline JSON")
    parser.add_argument("--markdown", type=Path, default=None, help="Write Markdown report to path")
    parser.add_argument("--fail-on-regression", action="store_true", help="Exit 1 if any metric regressed vs baseline")
    parser.add_argument("--verbose", action="store_true", help="Show server/HTTP INFO logs during benchmark run")
    args = parser.parse_args(argv)

    if not args.verbose:
        logging.disable(logging.WARNING)
        for name in ("uvicorn", "uvicorn.error", "uvicorn.access", "httpx", "mcp", "src"):
            logging.getLogger(name).setLevel(logging.CRITICAL)

    report = run_all(args.suite)

    if args.save_baseline is not None:
        save_report(report, args.save_baseline)
    if args.output is not None:
        save_report(report, args.output)

    diffs = None
    if args.compare is not None:
        baseline = load_report(args.compare)
        diffs = compare_reports(baseline, report)

    md = format_summary_markdown(report, diffs=diffs)
    if args.markdown is not None:
        args.markdown.parent.mkdir(parents=True, exist_ok=True)
        args.markdown.write_text(md, encoding="utf-8")

    # Ensure UTF-8 output on Windows consoles
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    print(md)

    if args.fail_on_regression and diffs is not None:
        regressed = [d for d in diffs if d.status == "REGRESSED"]
        if regressed:
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
