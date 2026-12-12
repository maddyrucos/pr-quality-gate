"""Best-effort secret scrubbing at every audit and model boundary.

Configured credentials are replaced exactly; heuristics cover common accidental leaks.
This is not a guarantee of detecting arbitrary secrets embedded in source code.
"""

import re
from collections.abc import Iterable
from typing import Any

_SECRET_KEY = re.compile(
    r"(?:.*[_-])?(?:password|passwd|secret|token|api[_-]?key|private[_-]?key|authorization)", re.I
)
_PATTERNS = (
    re.compile(
        r"-----BEGIN (?:[A-Z ]*PRIVATE KEY)-----.*?-----END (?:[A-Z ]*PRIVATE KEY)-----", re.S
    ),
    re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b"),
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9_.~+/=-]+"),
    re.compile(r"(?i)\bBasic\s+[A-Za-z0-9+/=]+"),
    re.compile(r"(?i)(?:https?|postgres(?:ql)?|mysql)://[^\s/@:]+:[^\s/@]+@"),
)
_ASSIGNMENT = re.compile(
    r"(?i)([\"']?\b(?:[A-Za-z0-9_]*(?:password|passwd|secret|token|api_key|private_key))"
    r"[\"']?\s*[:=]\s*)(?:\"[^\"\n]*\"|'[^'\n]*'|[^\s,;}]+)"
)


class Redactor:
    def __init__(self, secrets: Iterable[str] = ()) -> None:
        self._secrets = tuple(sorted({s for s in secrets if s}, key=len, reverse=True))

    def text(self, value: str) -> str:
        for secret in self._secrets:
            value = value.replace(secret, "[REDACTED]")
        for pattern in _PATTERNS:
            value = pattern.sub("[REDACTED]", value)

        def assignment(match: re.Match[str]) -> str:
            raw = match.group(0)[len(match.group(1)) :]
            replacement = "[REDACTED]"
            if raw[0] in {"'", '"'}:
                replacement = raw[0] + replacement + raw[0]
            return match.group(1) + replacement

        return _ASSIGNMENT.sub(assignment, value)

    def value(self, value: Any) -> Any:
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, dict):
            return {
                self.text(str(key)): (
                    "[REDACTED]" if _SECRET_KEY.fullmatch(str(key)) else self.value(item)
                )
                for key, item in value.items()
            }
        if isinstance(value, (list, tuple)):
            return [self.value(item) for item in value]
        return value
