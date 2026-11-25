"""Shared DNS resolution with an explicit, provenance-preserving fallback."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

try:
    import dns.resolver  # type: ignore
except ImportError:  # pragma: no cover
    dns = None  # type: ignore

PUBLIC_RESOLVERS = ("8.8.8.8", "1.1.1.1")


@dataclass(frozen=True)
class ResolveResult:
    answers: list[str]
    outcome: Literal["present", "absent", "unresolved"]
    resolver_used: str | None
    basis: str


def _resolve_once(name: str, rtype: str, *, resolver: str | None, timeout: float) -> ResolveResult:
    if dns is None:
        return ResolveResult([], "unresolved", None, "unavailable")
    try:
        client = dns.resolver.Resolver(configure=resolver is None)
        if resolver is not None:
            client.nameservers = [resolver]
        answers = [record.to_text() for record in client.resolve(name, rtype, lifetime=timeout)]
        return ResolveResult(answers, "present" if answers else "absent", resolver or "default", "default" if resolver is None else f"fallback:{resolver}")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return ResolveResult([], "absent", resolver or "default", "default" if resolver is None else f"fallback:{resolver}")
    except Exception:
        return ResolveResult([], "unresolved", resolver or "default", "default" if resolver is None else f"fallback:{resolver}")


def resolve_with_fallback(name: str, rtype: str, *, timeout: float = 6, public_resolvers: tuple[str, ...] = PUBLIC_RESOLVERS) -> ResolveResult:
    """Use the system resolver first; only errors trigger one query per public fallback."""
    initial = _resolve_once(name, rtype, resolver=None, timeout=timeout)
    if initial.outcome != "unresolved":
        return initial
    for resolver in public_resolvers:
        result = _resolve_once(name, rtype, resolver=resolver, timeout=timeout)
        if result.outcome != "unresolved":
            return result
    return initial


def resolver_note(results: list[ResolveResult]) -> str:
    fallbacks = sorted({item.resolver_used for item in results if item.basis.startswith("fallback:") and item.resolver_used})
    return f" (resolver={','.join(fallbacks)} fallback)" if fallbacks else ""
