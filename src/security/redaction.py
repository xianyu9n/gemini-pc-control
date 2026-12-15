"""Shared, local-only masking for audit and approval text (never executable payloads)."""

from __future__ import annotations

import re

HIDDEN = "[已隐藏]"

# Match the authority before looking for assignments: userinfo may itself contain
# punctuation or multiple '@'s. Never include the path, query or fragment.
_AUTHORITY = re.compile(r"(?i)\b([a-z][a-z0-9+.-]{0,31}://)([^\s/?#\"`]+)")
_NAME = r"(?:token|password|passwd|secret|api[_-]?key|pin|credential|cookie)"
_INLINE = re.compile(
    r"(?P<prefix>"
    r"\bBearer\s+"
    r"|\bAuthorization['\"]?\s*[:=]\s*(?:(?:Basic|Bearer)\s+)?"
    rf"|{_NAME}['\"]?\s*[:=]\s*"
    rf"|(?<!\w)--?[\w.-]{{0,64}}{_NAME}\s+"
    r")"
    # Mask quoted values as one unit, including an unterminated preview.
    r"""(?:"(?:\\.|[^"\\])*(?:"|\\?$)|'(?:\\.|[^'\\])*(?:'|\\?$)|[^\s'"`&;|]+)""",
    re.IGNORECASE,
)


def redact_inline(text: str, *, clipped: bool = False) -> str:
    """Mask recognizable credential forms while keeping useful non-secret context."""
    def safe_authority(match: re.Match[str]) -> str:
        # If the preview ends inside an authority, '@' might be beyond the cut.
        if clipped and match.end() == len(text):
            return match[1] + HIDDEN
        return match[1] + match[2].rsplit("@", 1)[-1]

    cleaned = _AUTHORITY.sub(safe_authority, text) if "://" in text else text
    return _INLINE.sub(lambda m: m["prefix"] + HIDDEN, cleaned)
