"""Shared DNS resolution with an explicit, provenance-preserving fallback."""
from __future__ import annotations

from dataclasses import dataclass
import json
import socket
from typing import Literal
from urllib.parse import quote
from urllib.request import Request, urlopen

try:
    import dns.resolver  # type: ignore
except ImportError:  # pragma: no cover
    dns = None  # type: ignore

PUBLIC_RESOLVERS = ("8.8.8.8", "1.1.1.1")
_SYSTEM_DNS_UNREACHABLE = False


@dataclass(frozen=True)
class ResolveResult:
    answers: list[str]
    outcome: Literal["present", "absent", "unresolved"]
    resolver_used: str | None
    basis: str


def _doh_fallback(name: str, rtype: str, timeout: float = 4.0) -> ResolveResult | None:
    """Resolve via public DNS-over-HTTPS when UDP/53 is blocked or dnspython is absent."""
    try:
        url = f"https://dns.google/resolve?name={quote(name)}&type={quote(rtype)}"
        req = Request(url, headers={"Accept": "application/dns-json", "User-Agent": "SentinelX-Discovery/2.0"})
        with urlopen(req, timeout=timeout) as resp:  # nosec B310 - fixed DoH endpoint
            payload = json.loads(resp.read().decode("utf-8", "replace"))
        status = payload.get("Status")
        answers = [str(item.get("data")).strip() for item in (payload.get("Answer") or []) if item.get("data")]
        if answers:
            return ResolveResult(answers, "present", "dns.google-doh", "fallback:doh")
        if status in (0, 3):  # NOERROR (empty) or NXDOMAIN
            return ResolveResult([], "absent", "dns.google-doh", "fallback:doh")
    except Exception:
        pass
    if rtype.upper() == "A":
        try:
            ips = sorted({info[4][0] for info in socket.getaddrinfo(name, None, socket.AF_INET) if info[4]})
            if ips:
                return ResolveResult(ips, "present", "socket-getaddrinfo", "fallback:socket")
        except OSError:
            pass
    return None


def _resolve_once(name: str, rtype: str, *, resolver: str | None, timeout: float) -> ResolveResult:
    global _SYSTEM_DNS_UNREACHABLE
    if resolver is None and _SYSTEM_DNS_UNREACHABLE:
        return ResolveResult([], "unresolved", "default", "default")
    if dns is None:
        doh = _doh_fallback(name, rtype, timeout=min(timeout, 4.0))
        if doh is not None:
            return doh
        return ResolveResult([], "unresolved", None, "unavailable")
    effective_timeout = min(timeout, 2.0) if resolver is None else timeout
    try:
        client = dns.resolver.Resolver(configure=resolver is None)
        client.timeout = effective_timeout
        client.lifetime = effective_timeout
        if resolver is not None:
            client.nameservers = [resolver]
        answers = [record.to_text() for record in client.resolve(name, rtype, lifetime=effective_timeout)]
        return ResolveResult(answers, "present" if answers else "absent", resolver or "default", "default" if resolver is None else f"fallback:{resolver}")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return ResolveResult([], "absent", resolver or "default", "default" if resolver is None else f"fallback:{resolver}")
    except Exception:
        if resolver is None:
            _SYSTEM_DNS_UNREACHABLE = True
        if resolver is not None:
            doh = _doh_fallback(name, rtype, timeout=min(timeout, 4.0))
            if doh is not None:
                return doh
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
