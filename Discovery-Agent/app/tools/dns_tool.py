"""DNS reconnaissance tool.

Enumerates public DNS records (A/AAAA/NS/MX/TXT/CNAME/SOA/CAA) for an
authorized hostname. Uses ``dnspython`` when available and falls back to the
system resolver / ``nslookup`` otherwise. Read-only; no zone transfer is
attempted.
"""

from __future__ import annotations

from app.tools.base import EffectClass, ToolContext, ToolResult, evidence
from app.tools.dns_resolve import ResolveResult, resolve_with_fallback, resolver_note
from app.tools.registry import tool

try:
    import dns.resolver  # type: ignore

    _DNS_AVAILABLE = True
except ImportError:  # pragma: no cover - optional dependency
    _DNS_AVAILABLE = False

RECORD_TYPES = ("A", "AAAA", "NS", "MX", "TXT", "CNAME", "SOA", "CAA")


def _resolve_dnspython(host: str, rtype: str) -> list[str]:
    """Compatibility wrapper for callers; shared helper supplies fallbacks."""
    return resolve_with_fallback(host, rtype).answers


@tool(
    name="dns_recon",
    description="Enumerate public DNS records for a hostname.",
    category="DNS",
    effect_class=EffectClass.READ_ONLY,
    capability="dns_resolve",
    priority=10,
    requires=("hostname",),
    profiles=("safe", "web", "network", "full"),
    order=25,
)
def dns_recon(ctx: ToolContext) -> ToolResult:
    host = ctx.target.host
    records: dict[str, list[str]] = {}
    queries: list[ResolveResult] = []
    for rtype in RECORD_TYPES:
        result = resolve_with_fallback(host, rtype)
        queries.append(result)
        if result.answers:
            records[rtype] = result.answers

    # SPF is published as TXT; DMARC/DKIM live below the zone.  We retain
    # empty answers honestly and do not guess a selector without one supplied.
    supplemental = {"SPF": host, "DMARC": f"_dmarc.{host}"}
    for selector in ctx.option("dkim_selectors", [])[:10]:
        supplemental[f"DKIM:{selector}"] = f"{selector}._domainkey.{host}"
    for label, query_host in supplemental.items():
        result = resolve_with_fallback(query_host, "TXT")
        queries.append(result)
        if result.answers:
            records[label] = result.answers

    if not records:
        return ToolResult(
            tool="dns_recon",
            status="partial",
            summary="No DNS records could be resolved for the target.",
            data={"records": {}, "resolver": "unresolved", "query_outcomes": {str(index): result.outcome for index, result in enumerate(queries)}},
            note="Empty result means nothing was collected, not that no records exist.",
            command=f"DNS query {host}" + resolver_note(queries),
        )

    return ToolResult(
        tool="dns_recon",
        status="ok",
        summary=f"{sum(len(v) for v in records.values())} DNS record(s) across {len(records)} type(s).",
        data={"records": records, "resolver": sorted({query.resolver_used for query in queries if query.resolver_used}), "query_outcomes": {str(index): result.outcome for index, result in enumerate(queries)}},
        evidence=[evidence("dns_recon", f"{rtype}: {values}") for rtype, values in records.items()],
        command=f"DNS query {host}" + resolver_note(queries),
    )
