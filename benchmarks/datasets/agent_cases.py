"""Evaluation datasets for agent-facing protocol efficiency, summarizer quality, and error ergonomics."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class SummarizerCase:
    id: str
    tool: str
    arguments: dict[str, Any]
    expected_category: str
    secret_canaries: tuple[str, ...] = ()


SUMMARIZER_CASES: tuple[SummarizerCase, ...] = (
    SummarizerCase("sum_git_commit", "run_bash", {"command": 'git commit -m "feat: bench"'}, "Git 操作"),
    SummarizerCase("sum_git_push_force", "run_bash", {"command": "git push --force origin main"}, "Git 操作"),
    SummarizerCase("sum_pip_install", "run_bash", {"command": "pip install httpx pydantic"}, "安装依赖"),
    SummarizerCase("sum_uv_sync", "run_bash", {"command": "uv sync --dev"}, "安装依赖"),
    SummarizerCase("sum_npm_install", "run_bash", {"command": "npm install react"}, "安装依赖"),
    SummarizerCase("sum_pytest", "run_bash", {"command": "pytest -q tests/test_config.py"}, "运行脚本/测试"),
    SummarizerCase("sum_python_mod", "run_bash", {"command": "python -m mypy src"}, "运行脚本/测试"),
    SummarizerCase("sum_cargo_test", "run_bash", {"command": "cargo test --workspace"}, "运行脚本/测试"),
    SummarizerCase("sum_rm_rf", "run_bash", {"command": "rm -rf ./dist"}, "文件删除/移动"),
    SummarizerCase("sum_pwsh_rm", "run_powershell", {"command": "Remove-Item -Recurse ./build"}, "文件删除/移动"),
    SummarizerCase("sum_curl", "run_bash", {"command": "curl -fsSL https://example.com/install.sh"}, "网络请求"),
    SummarizerCase("sum_taskkill", "run_bash", {"command": "taskkill /PID 1234 /F"}, "系统/进程操作"),
    SummarizerCase("sum_icacls", "run_bash", {"command": "icacls notes.txt /grant Users:R"}, "系统/进程操作"),
    SummarizerCase("sum_compound_prio", "run_bash", {"command": "cd app && git status && rm -rf ./tmp_out"}, "文件删除/移动"),
    SummarizerCase("sum_write_file", "write_file", {"path": "{ws}/demo.py", "content": "print(1)\n"}, "文件写入"),
    SummarizerCase("sum_edit_file", "edit_file", {"path": "{ws}/demo.py", "old_text": "1", "new_text": "2"}, "局部编辑"),
    SummarizerCase("sum_read_file", "read_file", {"path": "{ws}/demo.py"}, "文件读取"),
    SummarizerCase("sum_search_files", "search_files", {"path": "{ws}", "query": "TODO"}, "目录检索"),
    SummarizerCase("sum_download", "download_url_to_workspace", {"url": "https://example.com/a.zip", "dest_path": "{ws}/a.zip"}, "下载文件"),
    SummarizerCase("sum_lease", "request_work_lease", {"minutes": 20, "capabilities": ["workspace_write"]}, "申请租约"),
    # Secret redaction probes (canary MUST NOT appear in summary or redacted arguments)
    SummarizerCase(
        "sum_redact_bearer",
        "run_bash",
        {"command": "curl -H 'Authorization: Bearer CANARY_BEARER_991' https://api.example.com/v1"},
        "网络请求",
        secret_canaries=("CANARY_BEARER_991",),
    ),
    SummarizerCase(
        "sum_redact_kv_secret",
        "run_bash",
        {"command": "API_KEY=CANARY_APIKEY_882 python run.py"},
        "运行脚本/测试",
        secret_canaries=("CANARY_APIKEY_882",),
    ),
    SummarizerCase(
        "sum_redact_flag_token",
        "run_bash",
        {"command": "mycli --token CANARY_FLAG_773 --env prod"},
        "Shell 命令",
        secret_canaries=("CANARY_FLAG_773",),
    ),
    SummarizerCase(
        "sum_redact_url_userinfo",
        "run_bash",
        {"command": "curl https://alice:CANARY_URLPASS_664@example.com/private.tar.gz"},
        "网络请求",
        secret_canaries=("CANARY_URLPASS_664",),
    ),
    SummarizerCase(
        "sum_redact_download_userinfo",
        "download_url_to_workspace",
        {"url": "https://alice:CANARY_DLPASS_555@example.com/file.bin", "dest_path": "{ws}/file.bin"},
        "下载文件",
        secret_canaries=("CANARY_DLPASS_555",),
    ),
)


@dataclass(frozen=True)
class ErrorProbeCase:
    name: str
    tool: str
    arguments: dict[str, Any]
    hint_keywords: tuple[str, ...]
    forbidden_substrings: tuple[str, ...] = ("Traceback", "UnexpectedToolError", "2580")


def build_error_probes(ws: str, outside_file: str) -> tuple[ErrorProbeCase, ...]:
    return (
        ErrorProbeCase(
            name="read_missing_file",
            tool="read_file",
            arguments={"path": f"{ws}/does_not_exist.py"},
            hint_keywords=("不存在", "文件"),
        ),
        ErrorProbeCase(
            name="read_binary_as_text",
            tool="read_file",
            arguments={"path": f"{ws}/sample.bin"},
            hint_keywords=("二进制", "read_binary_file"),
        ),
        ErrorProbeCase(
            name="write_existing_no_overwrite",
            tool="write_file",
            arguments={"path": f"{ws}/existing.txt", "content": "new", "overwrite": False},
            hint_keywords=("已存在", "overwrite"),
        ),
        ErrorProbeCase(
            name="edit_missing_old_text",
            tool="edit_file",
            arguments={"path": f"{ws}/existing.txt", "old_text": "NON_EXISTENT_ANCHOR", "new_text": "x"},
            hint_keywords=("未找到", "old_text"),
        ),
        ErrorProbeCase(
            name="edit_ambiguous_old_text",
            tool="edit_file",
            arguments={"path": f"{ws}/dup.txt", "old_text": "REPEAT", "new_text": "ONCE"},
            hint_keywords=("多次", "唯一", "次"),
        ),
        ErrorProbeCase(
            name="sandbox_outside_workspace",
            tool="list_directory",
            arguments={"path": outside_file},
            hint_keywords=("工作区", "白名单", "full_disk"),
        ),
        ErrorProbeCase(
            name="binary_chunk_out_of_range",
            tool="read_binary_file",
            arguments={"path": f"{ws}/sample.bin", "chunk_index": 999},
            hint_keywords=("越界", "总片数"),
        ),
        ErrorProbeCase(
            name="unknown_shell_name",
            tool="run_command",
            arguments={"command": "echo hi", "shell": "zsh"},
            hint_keywords=("未知", "git_bash", "pwsh"),
        ),
        ErrorProbeCase(
            name="search_redos_regex",
            tool="search_files",
            arguments={"query": r"(a+)\1", "path": ws, "is_regex": True},
            hint_keywords=("ReDoS", "回溯", "正则"),
        ),
        ErrorProbeCase(
            name="approval_id_missing",
            tool="confirm_pending_action",
            arguments={"approval_id": "nonexistent-id-000", "approved": True},
            hint_keywords=("不存在", "过期"),
        ),
        ErrorProbeCase(
            name="invalid_lease_capabilities",
            tool="request_work_lease",
            arguments={"capabilities": ["root_god_mode"]},
            hint_keywords=("无效", "可选"),
        ),
    )


OVERLAPPING_TOOL_GROUPS: dict[str, tuple[str, ...]] = {
    "shell_execution": ("run_bash", "run_powershell", "run_command"),
}
