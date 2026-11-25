"""DNS-only email authentication and MX collection; no DKIM selector guessing."""
from __future__ import annotations
import ipaddress
from dataclasses import dataclass
from typing import Literal
from app.tools.base import EffectClass, ToolContext, ToolResult, evidence
from app.tools.dns_resolve import resolve_with_fallback, resolver_note
from app.tools.registry import tool

@dataclass(frozen=True)
class DnsQuery:
    outcome: Literal["present", "absent", "unresolved"]
    values: list[str]
    resolver_used: str | None = None
    basis: str = "default"


def _query(host: str, record_type: str) -> DnsQuery:
    """Keep an empty DNS answer distinct from a resolver/transport failure."""
    result = resolve_with_fallback(host, record_type)
    return DnsQuery(result.outcome, result.answers, result.resolver_used, result.basis)


def _txt(host: str) -> DnsQuery:
    result = _query(host, "TXT")
    return DnsQuery(result.outcome, [x.strip('"') for x in result.values])

def _mx_host(record: str) -> str: return record.split()[-1].rstrip(".")
def _same_network(left: str, right: str) -> bool:
    try:
        return ipaddress.ip_address(left).version == ipaddress.ip_address(right).version and ipaddress.ip_network(f"{left}/24" if ":" not in left else f"{left}/64", strict=False) == ipaddress.ip_network(f"{right}/24" if ":" not in right else f"{right}/64", strict=False)
    except ValueError:
        return False

def _origin_ips(prior: dict) -> list[str]:
    data = (prior.get("origin_discovery", {}) or {}).get("data", {}) or {}
    values = data.get("origin_candidates", data.get("candidates", []))
    found: list[str] = []
    for value in values if isinstance(values, list) else []:
        if isinstance(value, str): found.append(value)
        elif isinstance(value, dict): found.extend(str(value.get(key)) for key in ("ip", "address") if value.get(key))
    return found

@tool(name="email_auth", description="Collect SPF, DMARC, supplied-selector DKIM, and MX DNS records.", category="DNS", effect_class=EffectClass.READ_ONLY, capability="email_auth", requires=("domain",), profiles=("network", "web", "full"), order=91)
def email_auth(ctx: ToolContext) -> ToolResult:
    """Does not brute-force DKIM selectors or rate email-security posture as a finding."""
    domain = ctx.target.host
    root_txt, dmarc_txt = _txt(domain), _txt("_dmarc." + domain)
    spf = [x for x in root_txt.values if x.lower().startswith("v=spf1")]
    dmarc = [x for x in dmarc_txt.values if x.lower().startswith("v=dmarc1")]
    spf_present = None if root_txt.outcome == "unresolved" else bool(spf)
    dmarc_present = None if dmarc_txt.outcome == "unresolved" else bool(dmarc)
    selectors = ctx.option("dkim_selectors", []) or []
    dkim_queries = {str(s): _txt(f"{s}._domainkey.{domain}") for s in selectors}
    dkim = {selector: query.values for selector, query in dkim_queries.items()}
    dkim_status = "unassessed" if not selectors else "unresolved" if any(q.outcome == "unresolved" for q in dkim_queries.values()) else "assessed"
    mx_query = _query(domain, "MX")
    mx = []
    address_unresolved = False
    for item in mx_query.values:
        host = _mx_host(item)
        a_query, aaaa_query = _query(host, "A"), _query(host, "AAAA")
        address_unresolved = address_unresolved or a_query.outcome == "unresolved" or aaaa_query.outcome == "unresolved"
        mx.append({"record": item, "host": host, "addresses": a_query.values + aaaa_query.values, "address_resolution": "unresolved" if a_query.outcome == "unresolved" or aaaa_query.outcome == "unresolved" else "resolved"})
    origin_ips = _origin_ips(ctx.option("prior_results", {}) or {})
    correlations = [{"mx_host": item["host"], "mx_ip": address, "origin_ip": candidate} for item in mx for address in item["addresses"] for candidate in origin_ips if _same_network(address, candidate)]
    unresolved = [name for name, outcome in (("SPF", root_txt.outcome), ("DMARC", dmarc_txt.outcome), ("MX", mx_query.outcome)) if outcome == "unresolved"]
    if dkim_status == "unresolved": unresolved.append("DKIM")
    if address_unresolved: unresolved.append("MX address resolution")
    status = "partial" if unresolved else "ok"
    label = lambda present: "unresolved" if present is None else str(present)
    summary = f"SPF={label(spf_present)}, DMARC={label(dmarc_present)}, {len(mx)} MX record(s); DKIM {dkim_status}."
    if unresolved: summary += " DNS resolution failed for: " + ", ".join(unresolved) + "."
    all_queries = [root_txt, dmarc_txt, mx_query, *dkim_queries.values()]
    return ToolResult(tool="email_auth", status=status, summary=summary, data={"domain": domain, "spf": spf, "spf_present": spf_present, "dmarc": dmarc, "dmarc_present": dmarc_present, "dkim": dkim, "dkim_status": dkim_status, "dkim_outcomes": {selector: query.outcome for selector, query in dkim_queries.items()}, "mx": mx, "mx_present": None if mx_query.outcome == "unresolved" else bool(mx), "mx_outcome": mx_query.outcome, "origin_correlations": correlations, "spf_permissive": any("+all" in value.lower() for value in spf)}, evidence=[evidence("email_auth", summary)], command="DNS TXT/MX/A/AAAA queries" + resolver_note([type("Result", (), {"basis": query.basis, "resolver_used": query.resolver_used})() for query in all_queries]), note="DNS observations only; no selector guessing or mail delivery testing occurred. Any MX/origin range correlation is a weak infrastructure inference.")
