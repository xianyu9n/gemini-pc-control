"""Local, opt-in L2 review. No network client, free-form model input or authorization."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Literal

from pydantic import BaseModel, ConfigDict, Field

from ..config import TOOL_NAMES

# Only fixed labels reach the reviewer. ActionSummary.summary is for the owner,
# not the reviewer: even a redacted snippet may contain customer data.
_EFFECTS = {
    "运行脚本/测试": "project_code",
    "安装依赖": "dependencies",
    "网络请求": "network",
    "下载文件": "network_write",
    "文件写入": "file_write",
    "局部编辑": "file_write",
    "二进制写入": "file_write",
    "文件删除/移动": "file_change",
    "后台任务": "background",
    "系统/进程操作": "system",
    "Git 操作": "git",
    "Shell 命令": "shell",
    "屏幕截图": "screen",
}


@dataclass(frozen=True, slots=True)
class ReviewRequest:
    tool: str
    effect: str
    local_risk: Literal["high_risk"] = "high_risk"

    @classmethod
    def for_action(cls, tool: str, category: str) -> ReviewRequest:
        return cls(tool if tool in TOOL_NAMES else "unknown", _EFFECTS.get(category, "other"))


class _Response(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)
    decision: Literal["allow", "require_user", "deny"]
    confidence: float = Field(ge=0.0, le=1.0)
    reason: Literal["policy_unchanged", "operator_review", "policy_denied"]


@dataclass(frozen=True, slots=True)
class ReviewResult:
    decision: Literal["allow", "require_user", "deny"]
    reason: str
    confidence: float | None = None


Reviewer = Callable[[ReviewRequest], Awaitable[Any]]


async def local_mock(request: ReviewRequest) -> dict[str, object]:
    """Exercise the manual path when explicitly enabled; never guess that a command is safe."""
    return {"decision": "require_user", "confidence": 1.0, "reason": "operator_review"}


async def review(
    request: ReviewRequest,
    reviewer: Reviewer,
    *,
    timeout_ms: int,
    threshold: float,
) -> ReviewResult:
    """Fail closed to an owner proposal; cancellation always aborts the operation."""
    try:
        raw = await asyncio.wait_for(reviewer(request), timeout=timeout_ms / 1000)
    except TimeoutError:
        return ReviewResult("require_user", "timeout")
    except Exception:
        return ReviewResult("require_user", "unavailable")
    try:
        response = _Response.model_validate(raw)
    except (TypeError, ValueError):
        return ReviewResult("require_user", "invalid_response")
    if response.confidence < threshold:
        return ReviewResult("require_user", "low_confidence", response.confidence)
    expected = {"allow": "policy_unchanged", "require_user": "operator_review", "deny": "policy_denied"}
    if expected[response.decision] != response.reason:
        return ReviewResult("require_user", "invalid_response")
    return ReviewResult(response.decision, response.reason, response.confidence)
