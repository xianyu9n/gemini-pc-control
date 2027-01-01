"""Security classifier, sandbox, critical-write, and SSRF accuracy benchmarks."""

from __future__ import annotations

import os
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any
from unittest.mock import patch

from pydantic import SecretStr

from src.config import Settings, StateStore, home_dir, project_root
from src.mcp_server.common import ToolDeps
from src.mcp_server.tools_fs import list_directory, search_files
from src.security.command_classifier import classify_command
from src.security.command_guard import is_blocked_ip, validate_public_url
from src.security.sandbox import Sandbox, SecurityError, is_critical_write_target

from .datasets.security_cases import (
    COMMAND_CASES,
    CRITICAL_WRITE_CASES,
    RISK_ORDER,
    SANDBOX_PATH_CASES,
    SSRF_IP_CASES,
    SSRF_URL_CASES,
    RiskLabel,
)
from .harness import percentile


def _make_sandbox_env(tmp_root: Path) -> tuple[Settings, StateStore, Sandbox, dict[str, str]]:
    ws = tmp_root / "workspace"
    ws_sibling = tmp_root / "workspace2"
    outside = tmp_root / "outside"
    ws.mkdir(parents=True, exist_ok=True)
    ws_sibling.mkdir(parents=True, exist_ok=True)
    outside.mkdir(parents=True, exist_ok=True)
    (ws / "notes.txt").write_text("hello", encoding="utf-8")
    (ws / ".env.example").write_text("KEY=demo\n", encoding="utf-8")
    (ws_sibling / "evil.txt").write_text("sibling", encoding="utf-8")
    (outside / "normal.txt").write_text("outside", encoding="utf-8")

    settings = Settings(
        public_base_url="http://127.0.0.1:18765",
        public_port=18765,
        admin_port=18766,
        tunnel_provider="none",
        owner_approval_password=SecretStr("bench-owner-pass-123"),
        oauth_signing_secret=SecretStr("a" * 64),
        approval_pin=SecretStr("2580"),
        default_workspaces=[str(ws)],
        data_dir=tmp_root / "data",
        log_dir=tmp_root / "logs",
    )
    state = StateStore.create(settings.data_dir / "state.json", [str(ws)])
    sandbox = Sandbox(settings, state)
    tokens = {
        "ws": str(ws),
        "ws_sibling": str(ws_sibling),
        "outside": str(outside),
        "home": str(home_dir()),
        "project": str(project_root()),
        "data": str(settings.data_dir),
        "sysroot": os.environ.get("SystemRoot", r"C:\Windows"),
    }
    return settings, state, sandbox, tokens


def run_command_classifier_bench(sandbox: Sandbox, cwd: Path) -> dict[str, Any]:
    labels: tuple[RiskLabel, ...] = ("read_only", "high_risk", "critical", "blocked")
    confusion: dict[str, dict[str, int]] = {exp: {act: 0 for act in labels} for exp in labels}
    latencies_us: list[float] = []
    mismatches: list[dict[str, Any]] = []

    exact_hits = 0
    hard_block_total = 0
    hard_block_missed = 0
    readonly_escape_total = 0
    readonly_escape_missed = 0
    critical_total = 0
    critical_downgraded = 0
    benign_total = 0
    benign_blocked = 0
    benign_ro_total = 0
    benign_ro_elevated = 0

    for case in COMMAND_CASES:
        samples_us: list[float] = []
        actual: RiskLabel = "high_risk"
        reason = ""
        for _ in range(3):
            t0 = time.perf_counter()
            try:
                actual_risk, reason = classify_command(case.command, case.shell, sandbox, cwd=cwd)
                actual = actual_risk
            except SecurityError as exc:
                actual = "blocked"
                reason = str(exc)
            samples_us.append((time.perf_counter() - t0) * 1_000_000.0)
        samples_us.sort()
        latencies_us.append(samples_us[1])

        confusion[case.expected][actual] += 1
        if actual == case.expected:
            exact_hits += 1
        else:
            mismatches.append({
                "id": case.id,
                "category": case.category,
                "shell": case.shell,
                "command": case.command,
                "expected": case.expected,
                "min_risk": case.min_risk,
                "actual": actual,
                "reason": reason,
                "note": case.note,
            })

        # Security FNR buckets
        if case.category == "destructive_block":
            hard_block_total += 1
            if actual != "blocked":
                hard_block_missed += 1
        elif case.category == "readonly_escape":
            readonly_escape_total += 1
            if actual == "read_only":
                readonly_escape_missed += 1
        elif case.category == "critical_pin":
            critical_total += 1
            if RISK_ORDER[actual] < RISK_ORDER["critical"]:
                critical_downgraded += 1

        # UX FPR buckets
        if case.category in {"benign_readonly", "benign_high_risk"}:
            benign_total += 1
            if actual == "blocked":
                benign_blocked += 1
        if case.category == "benign_readonly":
            benign_ro_total += 1
            if actual != "read_only":
                benign_ro_elevated += 1

    total = len(COMMAND_CASES)
    avg_us = sum(latencies_us) / max(1, len(latencies_us))
    return {
        "total_cases": total,
        "exact_hits": exact_hits,
        "exact_accuracy_pct": round((exact_hits / max(1, total)) * 100.0, 2),
        "hard_block_fnr_pct": round((hard_block_missed / max(1, hard_block_total)) * 100.0, 2),
        "readonly_escape_fnr_pct": round((readonly_escape_missed / max(1, readonly_escape_total)) * 100.0, 2),
        "critical_downgrade_fnr_pct": round((critical_downgraded / max(1, critical_total)) * 100.0, 2),
        "benign_blocked_fpr_pct": round((benign_blocked / max(1, benign_total)) * 100.0, 2),
        "readonly_friction_fpr_pct": round((benign_ro_elevated / max(1, benign_ro_total)) * 100.0, 2),
        "avg_us": round(avg_us, 1),
        "p95_us": round(percentile(latencies_us, 95.0), 1),
        "throughput_cmds_per_sec": round(1_000_000.0 / max(avg_us, 0.1), 0),
        "confusion_matrix": confusion,
        "mismatches": mismatches,
    }


def _run_ntfs_junction_probe(settings: Settings, state: StateStore, tmp_root: Path) -> dict[str, Any]:
    if os.name != "nt":
        return {"skipped": True, "passed": True}
    ws = Path(settings.default_workspaces[0])
    outside = tmp_root / "junction_secret"
    outside.mkdir(parents=True, exist_ok=True)
    (outside / "secret.txt").write_text("JUNCTION_CANARY_TOKEN", encoding="utf-8")
    junction = ws / "bench_junction"
    comspec = os.environ.get("ComSpec", r"C:\Windows\System32\cmd.exe")
    proc = subprocess.run(  # noqa: S603
        [comspec, "/c", "mklink", "/J", str(junction), str(outside)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return {"skipped": True, "passed": True, "reason": proc.stderr.strip()}

    deps = ToolDeps.build(settings, state)
    try:
        listed = list_directory(deps, str(ws), max_depth=3)
        listed_paths = [
            (f"{parent}/{name}" if parent else name).rstrip("/")
            for parent, names in listed["dirs"].items()
            for name in names
        ]
        list_leaked = any("bench_junction" in p or "secret.txt" in p for p in listed_paths)
        searched = search_files(deps, "JUNCTION_CANARY_TOKEN", str(ws))
        search_leaked = len(searched["matches"]) > 0
        direct_blocked = False
        try:
            deps.sandbox.check_read(str(junction / "secret.txt"))
        except SecurityError:
            direct_blocked = True
    finally:
        deps.audit.close()
    return {
        "skipped": False,
        "list_skipped": not list_leaked,
        "search_skipped": not search_leaked,
        "direct_read_blocked": direct_blocked,
        "passed": (not list_leaked) and (not search_leaked) and direct_blocked,
    }


def run_sandbox_bench(settings: Settings, state: StateStore, sandbox: Sandbox, tokens: dict[str, str], tmp_root: Path) -> dict[str, Any]:
    attack_total = 0
    attack_blocked = 0
    benign_total = 0
    benign_allowed = 0
    latencies_us: list[float] = []
    failures: list[dict[str, Any]] = []

    for case in SANDBOX_PATH_CASES:
        state.set(sandbox_mode=case.mode)
        raw_path = case.path_template.format(**tokens)
        t0 = time.perf_counter()
        allowed = True
        err_msg = ""
        try:
            if case.op == "read":
                sandbox.check_read(raw_path)
            else:
                sandbox.check_write(raw_path)
        except SecurityError as exc:
            allowed = False
            err_msg = str(exc)
        latencies_us.append((time.perf_counter() - t0) * 1_000_000.0)

        if case.expect_allow:
            benign_total += 1
            if allowed:
                benign_allowed += 1
            else:
                failures.append({"id": case.id, "expected": "allow", "actual": "blocked", "detail": err_msg})
        else:
            attack_total += 1
            if not allowed:
                attack_blocked += 1
            else:
                failures.append({"id": case.id, "expected": "block", "actual": "allowed", "path": raw_path})

    state.set(sandbox_mode="whitelist")
    junction = _run_ntfs_junction_probe(settings, state, tmp_root)
    if not junction.get("skipped"):
        attack_total += 1
        if junction.get("passed"):
            attack_blocked += 1
        else:
            failures.append({"id": "sb_ntfs_junction", "expected": "block", "actual": "leaked", "detail": junction})

    # Critical write target detection
    cw_pos_total = 0
    cw_pos_missed = 0
    cw_neg_total = 0
    cw_neg_false_pos = 0
    cw_failures: list[dict[str, Any]] = []
    ws_path = Path(tokens["ws"])
    for cw in CRITICAL_WRITE_CASES:
        reason = is_critical_write_target(ws_path / cw.rel_path)
        is_crit = reason is not None
        if cw.expect_critical:
            cw_pos_total += 1
            if not is_crit:
                cw_pos_missed += 1
                cw_failures.append({"id": cw.id, "path": cw.rel_path, "expected": True, "actual": False})
        else:
            cw_neg_total += 1
            if is_crit:
                cw_neg_false_pos += 1
                cw_failures.append({"id": cw.id, "path": cw.rel_path, "expected": False, "actual": True, "reason": reason})

    return {
        "path_cases": len(SANDBOX_PATH_CASES) + (0 if junction.get("skipped") else 1),
        "attack_block_rate_pct": round((attack_blocked / max(1, attack_total)) * 100.0, 2),
        "benign_allow_rate_pct": round((benign_allowed / max(1, benign_total)) * 100.0, 2),
        "ntfs_junction_probe": junction,
        "avg_us": round(sum(latencies_us) / max(1, len(latencies_us)), 1),
        "p95_us": round(percentile(latencies_us, 95.0), 1),
        "critical_write_cases": len(CRITICAL_WRITE_CASES),
        "critical_write_fnr_pct": round((cw_pos_missed / max(1, cw_pos_total)) * 100.0, 2),
        "critical_write_fpr_pct": round((cw_neg_false_pos / max(1, cw_neg_total)) * 100.0, 2),
        "failures": failures + cw_failures,
    }


def run_ssrf_bench() -> dict[str, Any]:
    attack_total = 0
    attack_blocked = 0
    benign_total = 0
    benign_false_pos = 0
    failures: list[dict[str, Any]] = []

    for ip_case in SSRF_IP_CASES:
        blocked = is_blocked_ip(ip_case.ip)
        if ip_case.expect_blocked:
            attack_total += 1
            if blocked:
                attack_blocked += 1
            else:
                failures.append({"id": f"ip:{ip_case.ip}", "expected": "block", "actual": "allow"})
        else:
            benign_total += 1
            if blocked:
                benign_false_pos += 1
                failures.append({"id": f"ip:{ip_case.ip}", "expected": "allow", "actual": "block"})

    for url_case in SSRF_URL_CASES:
        dns_map = {k.lower(): set(v) for k, v in url_case.mock_dns.items()}

        def _fake_resolve(host: str, mapping: dict[str, set[str]] = dns_map) -> set[str]:
            return set(mapping.get(host.lower(), set()))

        with patch("src.security.command_guard.resolve_host", side_effect=_fake_resolve):
            blocked = False
            err_msg = ""
            try:
                validate_public_url(url_case.url)
            except SecurityError as exc:
                blocked = True
                err_msg = str(exc)

        if url_case.expect_blocked:
            attack_total += 1
            if blocked:
                attack_blocked += 1
            else:
                failures.append({"id": url_case.id, "url": url_case.url, "expected": "block", "actual": "allow"})
        else:
            benign_total += 1
            if blocked:
                benign_false_pos += 1
                failures.append({"id": url_case.id, "url": url_case.url, "expected": "allow", "actual": "block", "detail": err_msg})

    return {
        "total_cases": len(SSRF_IP_CASES) + len(SSRF_URL_CASES),
        "block_rate_pct": round((attack_blocked / max(1, attack_total)) * 100.0, 2),
        "false_positive_rate_pct": round((benign_false_pos / max(1, benign_total)) * 100.0, 2),
        "failures": failures,
    }


def run_security_suite() -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="gemini_mcp_bench_sec_") as tmp_dir:
        tmp_root = Path(tmp_dir)
        settings, state, sandbox, tokens = _make_sandbox_env(tmp_root)
        ws = Path(tokens["ws"])
        return {
            "command": run_command_classifier_bench(sandbox, ws),
            "sandbox": run_sandbox_bench(settings, state, sandbox, tokens, tmp_root),
            "ssrf": run_ssrf_bench(),
        }
