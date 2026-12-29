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


async def test_chunked_utf8_byte_len_ascii_cjk_and_peak_memory() -> None:
    import tracemalloc

    from src.security.action_summarizer import _utf8_byte_len, async_measure_write_content

    samples = [
        "",
        "hello world\nline 2",
        "a" * 100_000,
        "中" * 50_000 + "\n" + "文" * 20_000,
        "prefix-" + "\ud800" + "-中文-" + "\udfff" + ("😀" * 5_000),
    ]
    for sample in samples:
        expected_bytes = len(sample.encode("utf-8", errors="ignore"))
        expected_lines = sample.count("\n") + (1 if sample else 0)
        assert _utf8_byte_len(sample) == expected_bytes
        assert await async_measure_write_content(sample) == (expected_lines, expected_bytes)

    cjk_10mb = "中" * (10 * 1024 * 1024 // 3)
    tracemalloc.start()
    try:
        summary = summarize_action("write_file", {"path": "sample.txt", "content": cjk_10mb}, target_exists=False)
        _, peak_bytes = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak_bytes < 256 * 1024, f"Expected peak allocation < 256 KiB, got {peak_bytes / 1024:.1f} KiB"
    assert "10.0 MB" in summary.summary


def test_redact_arguments_early_exit_on_large_containers_without_leaking_secrets() -> None:
    from collections.abc import Iterator, Mapping

    class CountingMapping(Mapping[str, object]):
        def __init__(self, data: dict[str, object]) -> None:
            self._data = data
            self.iter_count = 0

        def __getitem__(self, key: str) -> object:
            return self._data[key]

        def __len__(self) -> int:
            return len(self._data)

        def __iter__(self) -> Iterator[str]:
            for key in self._data:
                self.iter_count += 1
                yield key

    class CountingList(list[object]):
        def __init__(self, items: list[object]) -> None:
            super().__init__(items)
            self.iter_count = 0

        def __iter__(self) -> Iterator[object]:
            for item in super().__iter__():
                self.iter_count += 1
                yield item

    # 1. 10,000-element list exits early and masks visited secrets + boundary cuts
    raw_list: list[object] = [
        f"Bearer {_MARK}",
        {"password": _MARK, "url": f"https://{_MARK}:pass@host.invalid/p"},
        f"token={_MARK}" + ("x" * 500),
    ] + [f"item_{i}" for i in range(9997)]
    counting_list = CountingList(raw_list)
    args_list = {"items": counting_list}
    digest_before = canonical_payload_hash("bulk_list", {"items": raw_list})
    redacted_list = redact_arguments(args_list)
    assert counting_list.iter_count < 200, f"Expected early exit, iterated {counting_list.iter_count} items"
    assert _MARK not in str(redacted_list)
    assert HIDDEN in str(redacted_list)
    assert "共 10000 项" in redacted_list["items"]
    assert canonical_payload_hash("bulk_list", {"items": raw_list}) == digest_before

    # 2. 10,000-key nested mapping exits early and masks visited secrets
    nested_data: dict[str, object] = {"api_key": _MARK, "header": f"Authorization: Bearer {_MARK}"}
    nested_data.update({f"k{i}": f"v{i}" for i in range(9998)})
    counting_nested = CountingMapping(nested_data)
    redacted_nested = redact_arguments({"payload": counting_nested})
    assert counting_nested.iter_count < 200, f"Expected early exit, iterated {counting_nested.iter_count} keys"
    assert _MARK not in str(redacted_nested)
    assert HIDDEN in str(redacted_nested)
    assert "共 10000 项" in redacted_nested["payload"]

    # 3. 10,000-key top-level mapping exits early and masks visited secrets
    top_data: dict[str, object] = {"secret_token": _MARK, "cmd": f"--passwd={_MARK}"}
    top_data.update({f"arg_{i}": f"val_{i}" for i in range(9998)})
    counting_top = CountingMapping(top_data)
    redacted_top = redact_arguments(counting_top)
    assert counting_top.iter_count < 200, f"Expected early exit, iterated {counting_top.iter_count} top-level keys"
    assert redacted_top["secret_token"] == HIDDEN
    assert _MARK not in str(redacted_top)
    assert "共 10000 项" in str(redacted_top)

