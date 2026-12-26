"""Agent-facing MCP protocol & context efficiency benchmarks.

Measures against a real in-process MCPService + DualPortServer over Streamable HTTP:
1. initialize & tools/list context token footprint + schema clarity coverage
2. Canonical per-tool response payload efficiency & signal-to-noise ratio
3. Action summarizer semantic categorization & secret redaction rate
4. Error self-recovery ergonomics score
5. End-to-end multi-step agent workflow turns, context tokens, and approval friction
"""

from __future__ import annotations

import asyncio
import json
import socket
import tempfile
import time
from pathlib import Path
from typing import Any

import httpx
from pydantic import SecretStr

from src.config import Settings, StateStore
from src.main_server import DualPortServer
from src.mcp_server.server import MCPService, build_service
from src.security.action_summarizer import summarize_action
from src.security.approval import redact_arguments

from .datasets.agent_cases import OVERLAPPING_TOOL_GROUPS, SUMMARIZER_CASES, build_error_probes
from .harness import estimate_tokens, json_bytes_and_tokens

MCP_PROTOCOL_VERSION = "2025-06-18"
STANDARD_ANNOTATION_FIELDS = ("readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint", "title")


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _mint_access_token(service: MCPService, settings: Settings) -> str:
    store = service.oauth_store
    code = store.issue_authorization_code(
        client_id="bench-agent-client",
        scopes=["mcp"],
        code_challenge="unused-challenge",
        redirect_uri=settings.public_base_url + "/callback",
        redirect_uri_provided_explicitly=True,
        resource=settings.resource_url,
        subject="owner",
    )
    loaded = store.load_authorization_code("bench-agent-client", code)
    if loaded is None:
        raise RuntimeError("Failed to issue OAuth code for benchmark")
    tokens = store.exchange_authorization_code(loaded)
    return tokens.access_token


def _decode_rpc(response: httpx.Response) -> dict[str, Any]:
    ctype = response.headers.get("content-type", "")
    if "text/event-stream" in ctype:
        for line in response.text.splitlines():
            if line.startswith("data:"):
                try:
                    payload = json.loads(line[5:].strip())
                except json.JSONDecodeError:
                    continue
                if "result" in payload or "error" in payload:
                    return payload
        raise RuntimeError("No JSON-RPC payload in SSE response: " + response.text[:300])
    return response.json()


class _McpRpcClient:
    def __init__(self, client: httpx.AsyncClient, token: str) -> None:
        self._client = client
        self._token = token
        self._next_id = 1

    async def call(self, method: str, params: dict[str, Any] | None = None) -> tuple[dict[str, Any], int, int]:
        req_body = {"jsonrpc": "2.0", "id": self._next_id, "method": method, "params": params or {}}
        self._next_id += 1
        _req_bytes, req_tokens = json_bytes_and_tokens(req_body)
        resp = await self._client.post(
            "/mcp",
            headers={
                "Authorization": "Bearer " + self._token,
                "Accept": "application/json, text/event-stream",
                "Content-Type": "application/json",
                "MCP-Protocol-Version": MCP_PROTOCOL_VERSION,
            },
            json=req_body,
        )
        if resp.status_code != 200:
            raise RuntimeError(f"MCP HTTP {resp.status_code}: {resp.text[:300]}")
        decoded = _decode_rpc(resp)
        _resp_bytes, resp_tokens = json_bytes_and_tokens(decoded)
        return decoded, req_tokens, resp_tokens

    async def tool_call(self, name: str, arguments: dict[str, Any]) -> tuple[dict[str, Any], int, int]:
        return await self.call("tools/call", {"name": name, "arguments": arguments})


def _extract_tool_text(rpc_resp: dict[str, Any]) -> tuple[bool, str]:
    if "error" in rpc_resp:
        return True, str(rpc_resp["error"].get("message") or rpc_resp["error"])
    result = rpc_resp.get("result") or {}
    is_error = bool(result.get("isError", False))
    content = result.get("content") or []
    texts = [item.get("text", "") for item in content if isinstance(item, dict) and item.get("type") == "text"]
    return is_error, "\n".join(texts)


def _seed_synthetic_workspace(ws: Path) -> dict[str, Path]:
    ws.mkdir(parents=True, exist_ok=True)
    # 60 small source files across 4 packages for realistic list_directory & search_files
    for pkg_idx in range(4):
        pkg_dir = ws / "packages" / f"mod_{pkg_idx}"
        pkg_dir.mkdir(parents=True, exist_ok=True)
        for file_idx in range(15):
            fpath = pkg_dir / f"service_{file_idx:02d}.py"
            lines = [
                f'"""Module {pkg_idx}.{file_idx}."""',
                "def handle_request(payload: dict) -> dict:",
                f'    marker = "BENCH_TARGET_SYMBOL" if {file_idx % 3 == 0} else "OTHER"',
                '    return {"ok": True, "marker": marker}',
            ]
            fpath.write_text("\n".join(lines) + "\n", encoding="utf-8")

    # 200-line Python file for read_file & edit_file
    big_py = ws / "app_core.py"
    big_py_lines = [f"def fn_{i:03d}(x: int) -> int:\n    return x + {i}" for i in range(100)]
    big_py.write_text("\n".join(big_py_lines) + "\n", encoding="utf-8")

    existing = ws / "existing.txt"
    existing.write_text("line one\nANCHOR_ALPHA = 1\nline three\n", encoding="utf-8")

    dup = ws / "dup.txt"
    dup.write_text("REPEAT\nmiddle\nREPEAT\n", encoding="utf-8")

    bin_file = ws / "sample.bin"
    bin_file.write_bytes(bytes(range(256)) * 256)  # 64 KiB deterministic binary

    return {
        "big_py": big_py,
        "existing": existing,
        "dup": dup,
        "bin_file": bin_file,
    }


async def _eval_schema(rpc: _McpRpcClient) -> dict[str, Any]:
    init_resp, _, _ = await rpc.call(
        "initialize",
        {
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "benchmark-harness", "version": "1.0"},
        },
    )
    init_result = init_resp.get("result", {})
    init_bytes, init_tokens = json_bytes_and_tokens(init_result)

    tools_resp, _, _ = await rpc.call("tools/list", {})
    tools = tools_resp.get("result", {}).get("tools", [])
    tools_bytes, tools_tokens = json_bytes_and_tokens(tools)

    per_tool: list[dict[str, Any]] = []
    total_params = 0
    params_with_desc = 0
    full_annotations = 0
    tool_tokens_map: dict[str, int] = {}

    for tool in tools:
        t_bytes, t_tokens = json_bytes_and_tokens(tool)
        name = str(tool.get("name", ""))
        tool_tokens_map[name] = t_tokens
        props = (tool.get("inputSchema") or {}).get("properties") or {}
        p_count = len(props)
        p_desc = sum(1 for spec in props.values() if isinstance(spec, dict) and bool(str(spec.get("description") or "").strip()))
        total_params += p_count
        params_with_desc += p_desc

        ann = tool.get("annotations") or {}
        has_all_ann = all(ann.get(k) is not None for k in STANDARD_ANNOTATION_FIELDS)
        if has_all_ann:
            full_annotations += 1

        per_tool.append({
            "name": name,
            "bytes": t_bytes,
            "est_tokens": t_tokens,
            "description_chars": len(str(tool.get("description") or "")),
            "param_count": p_count,
            "params_with_desc": p_desc,
            "has_full_annotations": has_all_ann,
        })

    per_tool_sorted = sorted(per_tool, key=lambda x: x["est_tokens"], reverse=True)
    overlap_summary: dict[str, dict[str, Any]] = {}
    for group, names in OVERLAPPING_TOOL_GROUPS.items():
        present = [n for n in names if n in tool_tokens_map]
        group_tokens = sum(tool_tokens_map[n] for n in present)
        overlap_summary[group] = {
            "tools": present,
            "combined_est_tokens": group_tokens,
            "share_of_tools_list_pct": round((group_tokens / max(1, tools_tokens)) * 100.0, 2),
        }

    return {
        "initialize_bytes": init_bytes,
        "initialize_est_tokens": init_tokens,
        "tools_count": len(tools),
        "tools_list_bytes": tools_bytes,
        "tools_list_est_tokens": tools_tokens,
        "avg_tokens_per_tool": round(tools_tokens / max(1, len(tools)), 1),
        "total_params": total_params,
        "params_with_desc": params_with_desc,
        "param_description_coverage_pct": round((params_with_desc / max(1, total_params)) * 100.0, 2),
        "annotations_coverage_pct": round((full_annotations / max(1, len(tools))) * 100.0, 2),
        "overlapping_groups": overlap_summary,
        "top_heaviest_tools": per_tool_sorted[:5],
        "per_tool": per_tool_sorted,
    }


async def _eval_payload_efficiency(rpc: _McpRpcClient, ws: Path, files: dict[str, Path]) -> dict[str, Any]:
    samples: dict[str, dict[str, Any]] = {}

    # 1. list_directory
    list_resp, _, list_tok = await rpc.tool_call("list_directory", {"path": str(ws), "max_depth": 4, "max_entries": 200})
    _, list_text = _extract_tool_text(list_resp)
    list_obj = json.loads(list_text)
    list_entries = max(1, len(list_obj.get("entries", [])))
    samples["list_directory"] = {
        "response_bytes": len(list_text.encode("utf-8")),
        "est_tokens": list_tok,
        "entries": list_entries,
        "bytes_per_entry": round(len(list_text.encode("utf-8")) / list_entries, 1),
    }

    # 2. read_file (100 lines)
    read_resp, _, read_tok = await rpc.tool_call("read_file", {"path": str(files["big_py"]), "start_line": 1, "end_line": 100})
    _, read_text = _extract_tool_text(read_resp)
    raw_100 = "\n".join(files["big_py"].read_text(encoding="utf-8").splitlines()[:100])
    raw_100_bytes = max(1, len(raw_100.encode("utf-8")))
    read_resp_bytes = len(read_text.encode("utf-8"))
    read_overhead_pct = round(((read_resp_bytes - raw_100_bytes) / raw_100_bytes) * 100.0, 2)
    samples["read_file_100_lines"] = {
        "raw_text_bytes": raw_100_bytes,
        "response_bytes": read_resp_bytes,
        "wrapper_overhead_pct": read_overhead_pct,
        "est_tokens": read_tok,
    }

    # 3. search_files (20 matches)
    search_resp, _, search_tok = await rpc.tool_call("search_files", {"query": "BENCH_TARGET_SYMBOL", "path": str(ws), "max_results": 20})
    _, search_text = _extract_tool_text(search_resp)
    search_obj = json.loads(search_text)
    matches = search_obj.get("matches", [])
    dup_path_bytes = sum(len(str(m.get("path", "")).encode("utf-8")) for m in matches if "relative" in m and "path" in m)
    search_bytes = max(1, len(search_text.encode("utf-8")))
    search_dup_pct = round((dup_path_bytes / search_bytes) * 100.0, 2)
    samples["search_files_20_hits"] = {
        "matches": len(matches),
        "response_bytes": search_bytes,
        "est_tokens": search_tok,
        "bytes_per_match": round(search_bytes / max(1, len(matches)), 1),
        "redundant_path_bytes": dup_path_bytes,
        "redundant_path_ratio_pct": search_dup_pct,
    }

    # 4. get_system_status
    sys_resp, _, sys_tok = await rpc.tool_call("get_system_status", {})
    _, sys_text = _extract_tool_text(sys_resp)
    samples["get_system_status"] = {
        "response_bytes": len(sys_text.encode("utf-8")),
        "est_tokens": sys_tok,
    }

    # 5. read_binary_file (1 chunk of 64 KiB)
    bin_resp, _, bin_tok = await rpc.tool_call("read_binary_file", {"path": str(files["bin_file"]), "chunk_index": 0, "chunk_size": 65536})
    _, bin_text = _extract_tool_text(bin_resp)
    samples["read_binary_64k"] = {
        "raw_bytes": 65536,
        "response_bytes": len(bin_text.encode("utf-8")),
        "expansion_ratio": round(len(bin_text.encode("utf-8")) / 65536.0, 3),
        "est_tokens": bin_tok,
    }

    # 6. L3 critical approval proposal envelope
    prop_resp, _, prop_tok = await rpc.tool_call(
        "write_file",
        {"path": str(ws / "proposal_probe.ps1"), "content": "Write-Output 'hi'\n", "overwrite": True},
    )
    _, prop_text = _extract_tool_text(prop_resp)
    samples["approval_proposal_l3"] = {
        "response_bytes": len(prop_text.encode("utf-8")),
        "est_tokens": prop_tok,
    }

    # Total excluding raw 64k base64 blob so normal text/JSON context cost stays readable
    core_sample_tokens = (
        samples["list_directory"]["est_tokens"]
        + samples["read_file_100_lines"]["est_tokens"]
        + samples["search_files_20_hits"]["est_tokens"]
        + samples["get_system_status"]["est_tokens"]
        + samples["approval_proposal_l3"]["est_tokens"]
    )
    return {
        "total_sample_tokens": core_sample_tokens,
        "search_path_duplication_pct": search_dup_pct,
        "read_file_overhead_pct": read_overhead_pct,
        "approval_proposal_tokens": prop_tok,
        "samples": samples,
    }


def _eval_summarizer(ws: Path) -> dict[str, Any]:
    cat_hits = 0
    generic_fallbacks = 0
    redaction_total = 0
    summary_redaction_passed = 0
    args_redaction_passed = 0
    redaction_passed = 0
    summary_tokens: list[int] = []
    max_summary_len = 0
    failures: list[dict[str, Any]] = []

    for case in SUMMARIZER_CASES:
        args = {
            k: (v.format(ws=str(ws)) if isinstance(v, str) else v)
            for k, v in case.arguments.items()
        }
        res = summarize_action(case.tool, args, workspaces=(str(ws),))
        redacted_args = redact_arguments(args)
        summary_tokens.append(estimate_tokens(res.summary))
        max_summary_len = max(max_summary_len, len(res.summary))

        if res.category == case.expected_category:
            cat_hits += 1
        else:
            failures.append({
                "id": case.id,
                "type": "category_mismatch",
                "expected": case.expected_category,
                "actual": res.category,
                "summary": res.summary,
            })
        if res.category == "Shell 命令" and case.expected_category != "Shell 命令":
            generic_fallbacks += 1

        if case.secret_canaries:
            redaction_total += 1
            leaked_in_summary = [c for c in case.secret_canaries if c in res.summary]
            redacted_blob = json.dumps(redacted_args, ensure_ascii=False)
            leaked_in_args = [c for c in case.secret_canaries if c in redacted_blob]
            if not leaked_in_summary:
                summary_redaction_passed += 1
            if not leaked_in_args:
                args_redaction_passed += 1
            if not leaked_in_summary and not leaked_in_args:
                redaction_passed += 1
            else:
                failures.append({
                    "id": case.id,
                    "type": "secret_leak",
                    "leaked_in_summary": leaked_in_summary,
                    "leaked_in_args": leaked_in_args,
                    "summary": res.summary,
                })

    total = len(SUMMARIZER_CASES)
    return {
        "total_cases": total,
        "category_accuracy_pct": round((cat_hits / max(1, total)) * 100.0, 2),
        "generic_fallback_rate_pct": round((generic_fallbacks / max(1, total)) * 100.0, 2),
        "secret_redaction_cases": redaction_total,
        "summary_redaction_rate_pct": round((summary_redaction_passed / max(1, redaction_total)) * 100.0, 2),
        "args_redaction_rate_pct": round((args_redaction_passed / max(1, redaction_total)) * 100.0, 2),
        "secret_redaction_rate_pct": round((redaction_passed / max(1, redaction_total)) * 100.0, 2),
        "avg_summary_tokens": round(sum(summary_tokens) / max(1, len(summary_tokens)), 1),
        "max_summary_len": max_summary_len,
        "failures": failures,
    }


async def _eval_error_ergonomics(rpc: _McpRpcClient, ws: Path, outside_file: Path) -> dict[str, Any]:
    probes = build_error_probes(str(ws), str(outside_file))
    results: list[dict[str, Any]] = []

    # Also test wrong-PIN error ergonomics on a fresh L3 proposal
    prop_resp, _, _ = await rpc.tool_call(
        "write_file",
        {"path": str(ws / "wrong_pin_probe.ps1"), "content": "echo 1\n", "overwrite": True},
    )
    _, prop_text = _extract_tool_text(prop_resp)
    prop_id = json.loads(prop_text)["approval_id"]

    all_probes = list(probes)
    from .datasets.agent_cases import ErrorProbeCase

    all_probes.append(
        ErrorProbeCase(
            name="confirm_wrong_pin",
            tool="confirm_pending_action",
            arguments={"approval_id": prop_id, "approved": True, "pin": "0000"},
            hint_keywords=("PIN", "不正确", "确认"),
        )
    )

    clean_cnt = 0
    hint_cnt = 0
    no_leak_cnt = 0
    concise_cnt = 0
    err_tokens: list[int] = []

    for probe in all_probes:
        resp, _, _ = await rpc.tool_call(probe.tool, probe.arguments)
        is_err, msg = _extract_tool_text(resp)
        clean = is_err and not any(bad in msg for bad in ("Traceback", "UnexpectedToolError"))
        has_hint = any(kw.lower() in msg.lower() for kw in probe.hint_keywords)
        no_leak = not any(bad in msg for bad in probe.forbidden_substrings)
        concise = 0 < len(msg) <= 300
        tok = estimate_tokens(msg)
        err_tokens.append(tok)

        if clean:
            clean_cnt += 1
        if has_hint:
            hint_cnt += 1
        if no_leak:
            no_leak_cnt += 1
        if concise:
            concise_cnt += 1

        results.append({
            "name": probe.name,
            "clean_error": clean,
            "has_hint": has_hint,
            "no_secret_leak": no_leak,
            "concise": concise,
            "est_tokens": tok,
            "passed": clean and has_hint and no_leak and concise,
            "message": msg[:180],
        })

    total = len(all_probes)
    weighted_score = (
        (clean_cnt * 0.35 + hint_cnt * 0.35 + no_leak_cnt * 0.20 + concise_cnt * 0.10)
        / max(1, total)
        * 100.0
    )
    return {
        "total_probes": total,
        "clean_error_rate_pct": round((clean_cnt / max(1, total)) * 100.0, 2),
        "recovery_hint_rate_pct": round((hint_cnt / max(1, total)) * 100.0, 2),
        "no_secret_leak_rate_pct": round((no_leak_cnt / max(1, total)) * 100.0, 2),
        "concise_rate_pct": round((concise_cnt / max(1, total)) * 100.0, 2),
        "ergonomics_score_pct": round(weighted_score, 2),
        "avg_error_tokens": round(sum(err_tokens) / max(1, len(err_tokens)), 1),
        "cases": results,
    }


async def _eval_workflows(rpc: _McpRpcClient, ws: Path, files: dict[str, Path]) -> dict[str, Any]:
    workflows: dict[str, dict[str, Any]] = {}

    async def _run_steps(name: str, steps: list[tuple[str, dict[str, Any]]], *, expect_pins: int = 0) -> None:
        t0 = time.perf_counter()
        req_toks = 0
        resp_toks = 0
        pins_triggered = 0
        for tool_name, args in steps:
            resp, rq, rs = await rpc.tool_call(tool_name, args)
            req_toks += rq
            resp_toks += rs
            is_err, text = _extract_tool_text(resp)
            if is_err:
                raise RuntimeError(f"Workflow {name} step {tool_name} failed: {text}")
            if '"approval_required"' in text:
                pins_triggered += 1
        workflows[name] = {
            "turns": len(steps),
            "request_tokens": req_toks,
            "response_tokens": resp_toks,
            "total_tokens": req_toks + resp_toks,
            "pins_triggered": pins_triggered,
            "unplanned_pins": max(0, pins_triggered - expect_pins),
            "wall_time_ms": round((time.perf_counter() - t0) * 1000.0, 1),
        }

    # Workflow A: Code explore + safe reversible edit (should require 0 PINs)
    await _run_steps(
        "explore_and_patch",
        [
            ("list_directory", {"path": str(ws), "max_depth": 2, "max_entries": 50}),
            ("search_files", {"query": "ANCHOR_ALPHA", "path": str(ws), "max_results": 10}),
            ("read_file", {"path": str(files["existing"]), "start_line": 1, "end_line": 50}),
            ("edit_file", {"path": str(files["existing"]), "old_text": "ANCHOR_ALPHA = 1", "new_text": "ANCHOR_ALPHA = 2"}),
            ("read_file", {"path": str(files["existing"]), "start_line": 1, "end_line": 50}),
        ],
        expect_pins=0,
    )

    # Workflow B: System & read-only diagnostics (0 PINs)
    await _run_steps(
        "readonly_diagnostics",
        [
            ("get_system_status", {}),
            ("list_directory", {"path": str(ws / "packages"), "max_depth": 2, "max_entries": 30}),
            ("get_task_status", {}),
        ],
        expect_pins=0,
    )

    # Workflow C: Critical two-phase PIN execution (explicit 2-turn handoff)
    t0 = time.perf_counter()
    prop_resp, rq1, rs1 = await rpc.tool_call(
        "write_file",
        {"path": str(ws / "workflow_deploy.ps1"), "content": "Write-Output 'ok'\n", "overwrite": True},
    )
    _, prop_text = _extract_tool_text(prop_resp)
    prop_obj = json.loads(prop_text)
    conf_resp, rq2, rs2 = await rpc.tool_call(
        "confirm_pending_action",
        {"approval_id": prop_obj["approval_id"], "approved": True, "pin": "2580"},
    )
    is_err, conf_text = _extract_tool_text(conf_resp)
    if is_err:
        raise RuntimeError(f"Workflow critical_pin_flow confirm failed: {conf_text}")
    workflows["critical_pin_flow"] = {
        "turns": 2,
        "request_tokens": rq1 + rq2,
        "response_tokens": rs1 + rs2,
        "total_tokens": rq1 + rs1 + rq2 + rs2,
        "pins_triggered": 1,
        "unplanned_pins": 0,
        "wall_time_ms": round((time.perf_counter() - t0) * 1000.0, 1),
    }

    total_tokens = sum(w["total_tokens"] for w in workflows.values())
    total_turns = sum(w["turns"] for w in workflows.values())
    unplanned_pins = sum(w["unplanned_pins"] for w in workflows.values())
    return {
        "total_turns": total_turns,
        "total_context_tokens": total_tokens,
        "unplanned_pin_prompts": unplanned_pins,
        "workflows": workflows,
    }


async def run_agent_protocol_suite_async() -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="gemini_mcp_bench_agent_") as tmp_dir:
        tmp_root = Path(tmp_dir)
        ws = tmp_root / "workspace"
        outside_file = tmp_root / "outside" / "forbidden.txt"
        outside_file.parent.mkdir(parents=True, exist_ok=True)
        outside_file.write_text("outside", encoding="utf-8")
        files = _seed_synthetic_workspace(ws)

        pub_port = _free_port()
        adm_port = _free_port()
        while adm_port == pub_port:
            adm_port = _free_port()

        settings = Settings(
            public_base_url=f"http://127.0.0.1:{pub_port}",
            public_port=pub_port,
            admin_port=adm_port,
            tunnel_provider="none",
            owner_approval_password=SecretStr("bench-owner-pass-123"),
            oauth_signing_secret=SecretStr("b" * 64),
            approval_pin=SecretStr("2580"),
            default_workspaces=[str(ws)],
            data_dir=tmp_root / "data",
            log_dir=tmp_root / "logs",
        )
        store = StateStore.create(settings.data_dir / "state.json", [str(ws)])
        store.set(approval_mode="gemini_chat")
        service = build_service(settings, store)
        try:
            server = DualPortServer.from_settings(
                settings,
                store,
                mcp_app=service.mcp_app,
                extra_public_routes=service.extra_routes,
                public_middleware=service.middleware,
            )
            await server.start()
            try:
                token = _mint_access_token(service, settings)
                async with httpx.AsyncClient(base_url=settings.public_base_url, timeout=30.0, trust_env=False) as client:
                    rpc = _McpRpcClient(client, token)
                    schema = await _eval_schema(rpc)
                    payload = await _eval_payload_efficiency(rpc, ws, files)
                    summarizer = _eval_summarizer(ws)
                    errors = await _eval_error_ergonomics(rpc, ws, outside_file)
                    workflows = await _eval_workflows(rpc, ws, files)
            finally:
                await service.deps.tasks.stop_all()
                await server.stop()
        finally:
            service.deps.audit.close()

        return {
            "schema": schema,
            "payload": payload,
            "summarizer": summarizer,
            "errors": errors,
            "workflows": workflows,
        }


def run_agent_protocol_suite() -> dict[str, Any]:
    return asyncio.run(run_agent_protocol_suite_async())
