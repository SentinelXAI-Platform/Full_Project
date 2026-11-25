"""Bounded domain-level collectors that extend the existing DNS/HTTP tools."""

from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import parse_qsl, quote, urlencode, urlparse, urlunparse

from app.config import settings
from app.net.http import request_with_retries
from app.safety.redaction import redact
from app.tools.base import EffectClass, ToolContext, ToolResult, evidence
from app.tools.dns_resolve import resolve_with_fallback
from app.tools.registry import tool


def _json(url: str, *, headers: dict[str, str] | None = None) -> object:
    response = request_with_retries(url, headers=headers, retries=0, follow_redirects=False)
    if not response.ok:
        return []
    try:
        return json.loads(response.text)
    except (TypeError, ValueError):
        return []


def _in_scope(name: str, domain: str) -> bool:
    value = name.strip().lower().lstrip("*.")
    return value == domain or value.endswith("." + domain)


def _historical_url_record(url: str, *, cap: int = 10) -> dict[str, object]:
    """Keep a URL shape plus bounded redacted parameter-value examples."""
    parsed = urlparse(url)
    values: dict[str, list[str]] = {}
    for name, value in parse_qsl(parsed.query, keep_blank_values=True):
        cleaned = "[REDACTED]" if any(token in name.lower() for token in ("token", "secret", "key", "password", "session", "auth")) else redact(value)
        bucket = values.setdefault(name, [])
        if cleaned not in bucket and len(bucket) < cap:
            bucket.append(cleaned)
    shape = urlunparse(parsed._replace(query=urlencode([(name, "") for name in values])))
    return {"url": shape, "parameter_values": values}


def _parameter_names_only(url: str) -> str:
    """Compatibility helper retaining the old names-only URL shape."""
    return str(_historical_url_record(url)["url"])


@tool(name="passive_subdomains", description="Passive crt.sh/API subdomain collection with graceful source fallback.", category="OSINT", effect_class=EffectClass.PASSIVE, capability="passive_subdomain", requires=("hostname",), profiles=("web", "network", "full"), order=74)
def passive_subdomains(ctx: ToolContext) -> ToolResult:
    domain = ctx.target.host
    found: set[str] = set()
    sources: dict[str, str] = {}
    crt = _json(f"https://crt.sh/?q=%25.{quote(domain)}&output=json")
    if isinstance(crt, list):
        for item in crt:
            if isinstance(item, dict):
                for name in str(item.get("name_value", "")).splitlines():
                    if _in_scope(name, domain):
                        found.add(name.strip().lower().lstrip("*."))
                        sources["crt.sh"] = "ok"
    else:
        sources["crt.sh"] = "unavailable"
    if settings.virustotal_api_key:
        vt = _json(f"https://www.virustotal.com/api/v3/domains/{quote(domain)}/subdomains?limit=40", headers={"x-apikey": settings.virustotal_api_key})
        for item in (vt.get("data", []) if isinstance(vt, dict) else []):
            name = str((item or {}).get("id", ""))
            if _in_scope(name, domain):
                found.add(name)
                sources["virustotal"] = "ok"
    if settings.chaos_api_key:
        chaos = _json(f"https://dns.projectdiscovery.io/dns/{quote(domain)}/subdomains", headers={"Authorization": settings.chaos_api_key})
        for name in (chaos.get("subdomains", []) if isinstance(chaos, dict) else []):
            candidate = f"{name}.{domain}" if "." not in str(name) else str(name)
            if _in_scope(candidate, domain):
                found.add(candidate)
                sources["chaos"] = "ok"
    if settings.securitytrails_api_key:
        trails = _json(
            f"https://api.securitytrails.com/v1/domain/{quote(domain)}/subdomains",
            headers={"APIKEY": settings.securitytrails_api_key},
        )
        for name in (trails.get("subdomains", []) if isinstance(trails, dict) else []):
            candidate = f"{name}.{domain}"
            if _in_scope(candidate, domain):
                found.add(candidate)
                sources["securitytrails"] = "ok"
    for name in ("virustotal", "chaos", "securitytrails"):
        if name not in sources:
            sources[name] = "not_configured"
    values = sorted(found)[:settings.passive_subdomain_limit]
    return ToolResult(
        tool="passive_subdomains", status="ok" if values else "partial",
        summary=f"{len(values)} passive subdomain(s) collected.",
        data={"subdomains": values, "sources": sources, "truncated": len(found) > len(values)},
        evidence=[evidence("passive_subdomains", name) for name in values[:20]],
        command="crt.sh + configured passive APIs",
        note="API keys stay runtime-only and are never emitted.",
    )


@tool(name="subdomain_permutations", description="Bounded DNS permutations of previously observed subdomains.", category="DNS", effect_class=EffectClass.ACTIVE_PROBE, capability="subdomain_permutation", requires=("hostname",), profiles=("full",), order=81)
def subdomain_permutations(ctx: ToolContext) -> ToolResult:
    prior = ctx.option("prior_results", {}) or {}
    domain = ctx.target.host
    bases = (
        prior.get("passive_subdomains", {}).get("data", {}).get("subdomains", []) or []
    ) + list((prior.get("subdomain_enum", {}).get("data", {}).get("subdomains", {}) or {}).keys())
    mutations = ("dev", "staging", "test", "api", "old")
    candidates = sorted({f"{prefix}-{name}" for name in bases for prefix in mutations if _in_scope(name, domain)})[:settings.subdomain_limit]
    found: dict[str, list[str]] = {}
    with ThreadPoolExecutor(max_workers=min(20, max(1, len(candidates)))) as pool:
        futures = {pool.submit(resolve_with_fallback, name, "A", timeout=4): name for name in candidates}
        for future in as_completed(futures):
            answer = future.result()
            if answer.answers:
                found[futures[future]] = answer.answers
    return ToolResult(
        tool="subdomain_permutations", status="ok" if found else "partial",
        summary=f"{len(found)} resolved permutation(s) from {len(candidates)} candidates.",
        data={"subdomains": found, "tested": len(candidates)},
        evidence=[evidence("subdomain_permutations", host) for host in list(found)[:20]],
        command="bounded DNS permutation resolution",
    )


@tool(name="asn_correlation", description="RDAP ASN/prefix correlation for resolved target IPs.", category="OSINT", effect_class=EffectClass.READ_ONLY, capability="asn_correlation", requires=("host",), profiles=("network", "full"), order=29)
def asn_correlation(ctx: ToolContext) -> ToolResult:
    addresses = resolve_with_fallback(ctx.target.host, "A", timeout=4).answers if not ctx.target.is_ip else [ctx.target.host]
    records: list[dict] = []
    for address in addresses[:10]:
        raw = _json(f"https://rdap.org/ip/{quote(address)}")
        if isinstance(raw, dict):
            records.append({"address": address, "asn": str(raw.get("handle") or raw.get("name") or "unknown"), "name": raw.get("name"), "country": raw.get("country"), "cidr0_cidrs": raw.get("cidr0_cidrs", [])})
    return ToolResult(
        tool="asn_correlation", status="ok" if records else "partial",
        summary=f"{len(records)} address(es) correlated through RDAP.",
        data={"records": records},
        evidence=[evidence("asn_correlation", f"{item['address']} -> {item['asn']}") for item in records],
        command="RDAP IP lookup",
    )


@tool(name="historical_urls", description="Passive Wayback CDX URL collection with parameter names preserved.", category="OSINT", effect_class=EffectClass.PASSIVE, capability="historical_urls", requires=("hostname",), profiles=("web", "full"), order=86)
def historical_urls(ctx: ToolContext) -> ToolResult:
    domain = ctx.target.host
    raw = _json(f"https://web.archive.org/cdx/search/cdx?url=*.{quote(domain)}/*&output=json&fl=original,timestamp,statuscode&filter=statuscode:200&collapse=urlkey&limit=500")
    rows = raw[1:] if isinstance(raw, list) and raw else []
    urls: list[dict[str, object]] = []
    for row in rows:
        if isinstance(row, list) and row and _in_scope(urlparse(str(row[0])).hostname or "", domain):
            urls.append(_historical_url_record(str(row[0])))
    return ToolResult(
        tool="historical_urls", status="ok" if urls else "partial",
        summary=f"{len(urls)} historical URL(s) collected.",
        data={"urls": urls[:500]},
        evidence=[evidence("historical_urls", str(url["url"])) for url in urls[:20]],
        command="Wayback CDX passive query",
        note="Historical URLs are observations; no archived URL is requested by this tool.",
    )
