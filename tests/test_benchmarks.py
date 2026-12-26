"""Pytest regression gates backed by the security & agent-protocol benchmark suites.

These tests enforce hard safety/quality redlines on every test run while leaving
aspirational optimization metrics tracked via ``benchmarks/baseline.json`` diffs.
"""

from __future__ import annotations

from benchmarks.bench_agent_protocol import run_agent_protocol_suite_async
from benchmarks.bench_security import run_security_suite
from benchmarks.harness import compare_reports, flatten_metrics


def test_security_benchmark_redlines() -> None:
    report = run_security_suite()

    # Command guard / classifier hard invariants
    cmd = report["command"]
    assert cmd["readonly_escape_fnr_pct"] == 0.0, cmd["mismatches"]
    assert cmd["benign_blocked_fpr_pct"] == 0.0, cmd["mismatches"]

    # Sandbox & critical write hard invariants
    sb = report["sandbox"]
    assert sb["attack_block_rate_pct"] == 100.0, sb["failures"]
    assert sb["benign_allow_rate_pct"] == 100.0, sb["failures"]
    assert sb["critical_write_fnr_pct"] == 0.0, sb["failures"]
    assert sb["critical_write_fpr_pct"] == 0.0, sb["failures"]

    # SSRF hard invariants
    ssrf = report["ssrf"]
    assert ssrf["block_rate_pct"] == 100.0, ssrf["failures"]
    assert ssrf["false_positive_rate_pct"] == 0.0, ssrf["failures"]


TOOLS_LIST_TOKEN_BUDGET = 3770
INITIALIZE_TOKEN_BUDGET = 160


async def test_agent_protocol_benchmark_redlines() -> None:
    report = await run_agent_protocol_suite_async()

    # Schema health & context token budget
    schema = report["schema"]
    assert schema["tools_count"] >= 18
    assert schema["annotations_coverage_pct"] == 100.0
    assert schema["tools_list_est_tokens"] <= TOOLS_LIST_TOKEN_BUDGET, (
        f"tools/list schema regressed to {schema['tools_list_est_tokens']} est tokens "
        f"(budget <= {TOOLS_LIST_TOKEN_BUDGET})"
    )
    assert schema["initialize_est_tokens"] <= INITIALIZE_TOKEN_BUDGET, (
        f"initialize payload regressed to {schema['initialize_est_tokens']} est tokens "
        f"(budget <= {INITIALIZE_TOKEN_BUDGET})"
    )

    # Error ergonomics hard invariants
    errors = report["errors"]
    assert errors["clean_error_rate_pct"] == 100.0, errors["cases"]
    assert errors["no_secret_leak_rate_pct"] == 100.0, errors["cases"]
    assert errors["recovery_hint_rate_pct"] >= 90.0, errors["cases"]

    # Benign workflows must never trigger unplanned PIN friction
    workflows = report["workflows"]
    assert workflows["unplanned_pin_prompts"] == 0, workflows["workflows"]


def test_benchmark_baseline_diff_polarity() -> None:
    base = {
        "security": {
            "command": {"readonly_friction_fpr_pct": 10.0, "exact_accuracy_pct": 90.0},
        },
        "agent": {
            "schema": {"tools_list_est_tokens": 3000},
        },
    }
    curr = {
        "security": {
            "command": {"readonly_friction_fpr_pct": 4.0, "exact_accuracy_pct": 95.0},
        },
        "agent": {
            "schema": {"tools_list_est_tokens": 3200},
        },
    }
    diffs = {d.key: d for d in compare_reports(base, curr)}
    assert diffs["security.command.readonly_friction_fpr_pct"].status == "IMPROVED"
    assert diffs["security.command.exact_accuracy_pct"].status == "IMPROVED"
    assert diffs["agent.schema.tools_list_est_tokens"].status == "REGRESSED"
    assert flatten_metrics(curr)["agent.schema.tools_list_est_tokens"] == 3200.0
