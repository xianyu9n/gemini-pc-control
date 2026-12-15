"""Pure display and path tests. No commands, network or actual audit files."""

from __future__ import annotations

import copy

import pytest

from src.security.action_summarizer import summarize_action
from src.security.approval import canonical_payload_hash, redact_arguments
from src.security.command_guard import _is_root_target
from src.security.redaction import HIDDEN, redact_inline

_MARK = "synthetic-marker"
_HOST = "files.example.invalid:8443"


@pytest.mark.parametrize(
    "template",
    [
        "Bearer {}",
        "Authorization: Basic {}",
        "Authorization: Bearer {}",
        "APP_TOKEN={}",
        "client_secret: '{} with spaces'",
        '--api-key "{} with spaces"',
        "--access-token {}",
        "--passwd={}",
        "pin: {}",
        'env: {"password": "{}"}',
        "https://{}:x@files.example.invalid/path",
        "https://u:{}@files.example.invalid/path",
        "https://u:{}@files.example.invalid/?token={}",
    ],
)
def test_inline_credentials_not_in_any_preview(template: str) -> None:
    text = template.replace("{}", _MARK)
    args = {"command": text}
    assert _MARK not in str(redact_arguments(args))
    assert _MARK not in summarize_action("run_bash", args).summary
    assert _MARK not in summarize_action("run_workspace_script", {"intent_summary": text}).summary
    assert "with spaces" not in redact_inline(text)
    assert args["command"] == text


@pytest.mark.parametrize("tool", ["download_url_to_workspace", "run_bash", "start_background_task"])
def test_host_and_port_kept_without_userinfo(tool: str) -> None:
    url = f"https://{_MARK}:p%40ss@{_HOST}/notes"
    args = {"url": url} if tool.startswith("download") else {"command": f"curl {url}"}
    for display in [summarize_action(tool, args).summary, str(redact_arguments(args))]:
        assert _HOST in display
        assert _MARK not in display and "p%40ss" not in display


def test_malformed_url_does_not_fall_back_to_raw_userinfo() -> None:
    url = f"https://{_MARK}:p@[bad-host/notes"
    assert _MARK not in summarize_action("download_url_to_workspace", {"url": url}).summary
    assert _MARK not in summarize_action("run_bash", {"command": f"curl {url}"}).summary


def test_nested_secrets_masked_without_changing_approval_payload() -> None:
    args = {"headers": [{"Authorization": _MARK}, {"label": "plain", "credentials": {"data": _MARK}}]}
    before = copy.deepcopy(args)
    digest = canonical_payload_hash("demo", args)
    display = str(redact_arguments(args))
    assert "plain" in display and HIDDEN in display and _MARK not in display
    assert args == before and canonical_payload_hash("demo", args) == digest


@pytest.mark.parametrize("prefix", ['password="', "--token '", "https://"])
def test_no_partial_secret_at_preview_cut(prefix: str) -> None:
    text = prefix + _MARK + ("x" * 500) + "@host.invalid"
    assert _MARK not in str(redact_arguments({"text": text}, max_chars=40))


def test_keep_plain_context_and_query_neighbors() -> None:
    text = "https://files.example.invalid/docs?keep=1&token=" + _MARK + "&show=2"
    result = redact_inline(text)
    assert _MARK not in result and "keep=1" in result and "&show=2" in result
    assert redact_inline(result) == result
    assert redact_inline("read docs/foo.txt") == "read docs/foo.txt"


@pytest.mark.parametrize("separator", ["\\", "\\\\", "//", "\\/"])
def test_drive_root_separator_normalization(separator: str) -> None:
    root = "Z:" + separator
    assert _is_root_target(root)
    assert _is_root_target(root + "*")
    assert not _is_root_target(root + "project")
    assert not _is_root_target(root + "project/file.txt")
