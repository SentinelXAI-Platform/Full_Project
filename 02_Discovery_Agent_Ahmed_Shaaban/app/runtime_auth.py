"""Ephemeral authentication runtime state.

This module deliberately has no persistence path. Raw values are held only in
memory while a single run executes, then removed in ``finally`` blocks.
"""

from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from threading import Lock


@dataclass
class SessionState:
    headers: dict[str, str]
    expired: bool = False
    expiry_reason: str | None = None
    scope_adjacent: list[str] = field(default_factory=list)


_SESSIONS: dict[str, SessionState] = {}
_LOCK = Lock()
_ACTIVE_HEADERS: ContextVar[dict[str, str]] = ContextVar("active_auth_headers", default={})
_ACTIVE_SESSION: ContextVar[SessionState | None] = ContextVar("active_auth_session", default=None)


def register(scan_id: str, headers: dict[str, str]) -> None:
    with _LOCK:
        _SESSIONS[scan_id] = SessionState(headers=dict(headers))


def get(scan_id: str) -> SessionState | None:
    with _LOCK:
        return _SESSIONS.get(scan_id)


def clear(scan_id: str) -> None:
    with _LOCK:
        _SESSIONS.pop(scan_id, None)


@contextmanager
def using(scan_id: str):
    session = get(scan_id)
    headers_token = _ACTIVE_HEADERS.set(dict(session.headers) if session else {})
    session_token = _ACTIVE_SESSION.set(session)
    try:
        yield session
    finally:
        _ACTIVE_SESSION.reset(session_token)
        _ACTIVE_HEADERS.reset(headers_token)


def active_headers() -> dict[str, str]:
    return dict(_ACTIVE_HEADERS.get())


def observe_response(status: int | None, location: str | None) -> None:
    session = _ACTIVE_SESSION.get()
    if not session or session.expired:
        return
    location_lower = (location or "").lower()
    login_redirect = status in {301, 302, 303, 307, 308} and any(
        marker in location_lower for marker in ("login", "signin", "sign-in", "auth")
    )
    if status == 401 or login_redirect:
        session.expired = True
        session.expiry_reason = "401" if status == 401 else "redirect_to_login"
    elif status == 403 and any(marker in location_lower for marker in ("login", "signin", "auth")):
        session.expired = True
        session.expiry_reason = "403_login_redirect"
