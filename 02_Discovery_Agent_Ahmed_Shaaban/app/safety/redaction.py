"""Secret redaction.

Tool output, HTTP headers and error strings may contain credentials or tokens.
Anything that crosses a display/export boundary is passed through here first.
"""

from __future__ import annotations

import re
from typing import Any

_PATTERNS = [
    re.compile(r"(?i)(authorization:\s*bearer\s+)[^\s,;]+"),
    re.compile(r"(?i)(api[_-]?key\s*[=:]\s*)[^\s&,;]+"),
    re.compile(r"(?i)(password\s*[=:]\s*)[^\s&,;]+"),
    re.compile(r"(?i)(passwd\s*[=:]\s*)[^\s&,;]+"),
    re.compile(r"(?i)(secret\s*[=:]\s*)[^\s&,;]+"),
    re.compile(r"(?i)(token\s*[=:]\s*)[^\s&,;]+"),
    re.compile(r"(?i)(set-cookie:\s*)[^\n]+"),
    re.compile(r"(?i)(x-api-key:\s*)[^\s]+"),
    re.compile(r"(?i)(cookie:\s*)[^\n]+"),
    re.compile(r"(?i)(proxy-authorization:\s*)[^\n]+"),
    re.compile(r"(?i)(access[_-]?token\s*[=:]\s*)[^\s&,;]+"),
    re.compile(r"(?i)(refresh[_-]?token\s*[=:]\s*)[^\s&,;]+"),
]

_REDACTED = "[REDACTED]"
_SENSITIVE_KEYS = {
    "authorization", "proxy-authorization", "cookie", "set-cookie",
    "x-api-key", "api-key", "apikey", "api_key", "token",
    "access_token", "refresh_token", "id_token", "secret", "password",
    "passwd", "credentials", "session", "sessionid", "session_id",
}


def redact(value: str) -> str:
    """Return ``value`` with credential-like substrings masked."""
    if not value:
        return value
    result = value
    for pattern in _PATTERNS:
        result = pattern.sub(lambda m: f"{m.group(1)}{_REDACTED}", result)
    return result


def redact_value(value: Any) -> Any:
    """Recursively clean arbitrary artifact data without mutating its source."""
    if isinstance(value, dict):
        return redact_mapping(value)
    if isinstance(value, list):
        return [redact_value(item) for item in value]
    if isinstance(value, tuple):
        return tuple(redact_value(item) for item in value)
    return redact(value) if isinstance(value, str) else value


def redact_mapping(mapping: dict[str, Any]) -> dict[str, Any]:
    """Recursively redact a mapping/list structure in an in-place-safe fashion."""
    cleaned: dict[str, Any] = {}
    for key, value in mapping.items():
        lowered = str(key).lower().replace("_", "-")
        if lowered in {name.replace("_", "-") for name in _SENSITIVE_KEYS}:
            cleaned[key] = _REDACTED
        else:
            cleaned[key] = redact_value(value)
    return cleaned
