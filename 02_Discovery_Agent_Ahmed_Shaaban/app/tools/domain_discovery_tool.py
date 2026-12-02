"""Bounded domain-level collectors that extend the existing DNS/HTTP tools."""

from __future__ import annotations

import json
import re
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


@tool(name="passive_subdomains", description="Passive crt.sh, CertSpotter, HackerTarget and API subdomain collection with graceful fallback.", category="OSINT", effect_class=EffectClass.PASSIVE, capability="passive_subdomain", requires=("hostname",), profiles=("web", "network", "full"), order=74)
def passive_subdomains(ctx: ToolContext) -> ToolResult:
    domain = ctx.target.host
    found: set[str] = set()
    sources: dict[str, str] = {}
    subdomain_sources: dict[str, list[str]] = {}

    def add_hit(name: str, src: str) -> None:
        if _in_scope(name, domain):
            cleaned = name.strip().lower().lstrip("*.")
            found.add(cleaned)
            bucket = subdomain_sources.setdefault(cleaned, [])
            if src not in bucket:
                bucket.append(src)

    # 1. Certificate Transparency via crt.sh
    crt = _json(f"https://crt.sh/?q=%25.{quote(domain)}&output=json")
    if isinstance(crt, list) and crt:
        for item in crt:
            if isinstance(item, dict):
                for name in str(item.get("name_value", "")).splitlines():
                    add_hit(name, "crt.sh")
        sources["crt.sh"] = "ok"
    else:
        sources["crt.sh"] = "unavailable"

    # 2. CertSpotter CT issuances (free public API, merges coverage crt.sh misses)
    certspotter = _json(
        f"https://api.certspotter.com/v1/issuances?domain={quote(domain)}&include_subdomains=true&expand=dns_names"
    )
    if isinstance(certspotter, list) and certspotter:
        for item in certspotter:
            if isinstance(item, dict):
                for name in item.get("dns_names") or []:
                    add_hit(str(name), "certspotter")
        sources["certspotter"] = "ok"
    else:
        sources["certspotter"] = "unavailable"

    host_ip_records: list[dict[str, Any]] = []
    seen_host_ip: set[tuple[str, str, str]] = set()

    def add_ip_record(host: str, ip: str, src: str, *, asn: str = "", asn_name: str = "") -> None:
        h = host.strip().lower().rstrip(".")
        ip_s = ip.strip()
        if not h or not ip_s or not _in_scope(h, domain):
            return
        key = (h, ip_s, src)
        if key not in seen_host_ip:
            seen_host_ip.add(key)
            rec: dict[str, Any] = {"host": h, "ip": ip_s, "source": src}
            if asn:
                rec["asn"] = asn
            if asn_name:
                rec["asn_name"] = asn_name
            host_ip_records.append(rec)

    # 3. HackerTarget passive DNS hostsearch (free text endpoint with host,ip pairs)
    try:
        ht_resp = request_with_retries(
            f"https://api.hackertarget.com/hostsearch/?q={quote(domain)}",
            retries=0,
            follow_redirects=False,
        )
        ht_text = (ht_resp.text or "").strip() if ht_resp.ok else ""
        if ht_text and "error" not in ht_text.lower() and "api count exceeded" not in ht_text.lower():
            for line in ht_text.splitlines():
                parts = [p.strip() for p in line.split(",")]
                host_part = parts[0].lower()
                add_hit(host_part, "hackertarget")
                if len(parts) >= 2 and re.match(r"^[0-9a-fA-F:.]+$", parts[1]):
                    add_ip_record(host_part, parts[1], "hackertarget")
            sources["hackertarget"] = "ok"
        else:
            sources["hackertarget"] = "unavailable"
    except Exception:
        sources["hackertarget"] = "unavailable"

    # 4. RapidDNS passive subdomain + IP table (free public HTML)
    try:
        rd_resp = request_with_retries(
            f"https://rapiddns.io/subdomain/{quote(domain)}?full=1",
            retries=0,
            follow_redirects=True,
        )
        rd_text = (rd_resp.text or "") if rd_resp.ok else ""
        if rd_text:
            row_rx = re.compile(
                r"<td>\s*([a-zA-Z0-9._-]+\." + re.escape(domain) + r")\s*</td>\s*<td>\s*(?:<a[^>]*>)?\s*([0-9a-fA-F:.]+)",
                re.I,
            )
            matched_rows = False
            for h_match, ip_match in row_rx.findall(rd_text):
                matched_rows = True
                add_hit(h_match, "rapiddns")
                add_ip_record(h_match, ip_match, "rapiddns")
            for host_match in re.findall(r"\b([a-zA-Z0-9_-]+(?:\.[a-zA-Z0-9_-]+)*\." + re.escape(domain) + r")\b", rd_text, re.I):
                add_hit(host_match, "rapiddns")
            sources["rapiddns"] = "ok" if matched_rows or any("rapiddns" in v for v in subdomain_sources.values()) else "unavailable"
        else:
            sources["rapiddns"] = "unavailable"
    except Exception:
        sources["rapiddns"] = "unavailable"

    # 5. DNSDumpster Official API (https://api.dnsdumpster.com/domain/{domain} via X-API-Key)
    dnsdumpster_key = str(ctx.option("dnsdumpster_api_key") or settings.dnsdumpster_api_key or "").strip()
    if dnsdumpster_key:
        dd = _json(f"https://api.dnsdumpster.com/domain/{quote(domain)}", headers={"X-API-Key": dnsdumpster_key})
        if isinstance(dd, dict):
            for section in ("a", "cname", "mx", "ns"):
                for entry in dd.get(section) or []:
                    if not isinstance(entry, dict):
                        continue
                    h = str(entry.get("host") or "").strip().lower()
                    if h:
                        add_hit(h, "dnsdumpster")
                    for ip_obj in entry.get("ips") or []:
                        if isinstance(ip_obj, dict) and ip_obj.get("ip"):
                            add_ip_record(
                                h or domain,
                                str(ip_obj["ip"]),
                                "dnsdumpster",
                                asn=str(ip_obj.get("asn") or ""),
                                asn_name=str(ip_obj.get("asn_name") or ""),
                            )
            sources["dnsdumpster"] = "ok"
        else:
            sources["dnsdumpster"] = "unavailable"

    if settings.virustotal_api_key:
        vt = _json(f"https://www.virustotal.com/api/v3/domains/{quote(domain)}/subdomains?limit=40", headers={"x-apikey": settings.virustotal_api_key})
        for item in (vt.get("data", []) if isinstance(vt, dict) else []):
            name = str((item or {}).get("id", ""))
            add_hit(name, "virustotal")
            if _in_scope(name, domain):
                sources["virustotal"] = "ok"
    if settings.chaos_api_key:
        chaos = _json(f"https://dns.projectdiscovery.io/dns/{quote(domain)}/subdomains", headers={"Authorization": settings.chaos_api_key})
        for name in (chaos.get("subdomains", []) if isinstance(chaos, dict) else []):
            candidate = f"{name}.{domain}" if "." not in str(name) else str(name)
            add_hit(candidate, "chaos")
            if _in_scope(candidate, domain):
                sources["chaos"] = "ok"
    if settings.securitytrails_api_key:
        trails = _json(
            f"https://api.securitytrails.com/v1/domain/{quote(domain)}/subdomains",
            headers={"APIKEY": settings.securitytrails_api_key},
        )
        for name in (trails.get("subdomains", []) if isinstance(trails, dict) else []):
            candidate = f"{name}.{domain}"
            add_hit(candidate, "securitytrails")
            if _in_scope(candidate, domain):
                sources["securitytrails"] = "ok"
    for name in ("virustotal", "chaos", "securitytrails", "dnsdumpster"):
        if name not in sources:
            sources[name] = "not_configured"
    values = sorted(found)[:settings.passive_subdomain_limit]
    return ToolResult(
        tool="passive_subdomains", status="ok" if values else "partial",
        summary=f"{len(values)} passive subdomain(s) collected across {sum(1 for v in sources.values() if v == 'ok')} source(s).",
        data={
            "subdomains": values,
            "subdomain_sources": {k: subdomain_sources[k] for k in values if k in subdomain_sources},
            "host_ip_records": host_ip_records[:250],
            "sources": sources,
            "truncated": len(found) > len(values),
        },
        evidence=[evidence("passive_subdomains", f"{name} ({', '.join(subdomain_sources.get(name, []))})") for name in values[:20]],
        command="crt.sh + certspotter + hackertarget + rapiddns + dnsdumpster_api + configured passive APIs",
        note="API keys stay runtime-only and are never emitted. DNSDumpster API runs when APS_DNSDUMPSTER_API_KEY is configured.",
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


@tool(name="historical_urls", description="Exhaustive passive Wayback CDX, OTX, URLScan & optional CLI archive URL collection.", category="OSINT", effect_class=EffectClass.PASSIVE, capability="historical_urls", requires=("hostname",), profiles=("web", "full"), order=86)
def historical_urls(ctx: ToolContext) -> ToolResult:
    domain = ctx.target.host
    cdx_url = f"https://web.archive.org/cdx/search/cdx?url=*.{quote(domain)}/*&output=json&fl=original,timestamp,statuscode&collapse=urlkey&limit=5000"
    xml_cdx_url = f"https://web.archive.org/cdx/search/cdx?url=*.{quote(domain)}/*&filter=original:.*\\.xml$&output=json&fl=original&collapse=urlkey&limit=200"
    otx_url = f"https://otx.alienvault.com/api/v1/indicators/domain/{quote(domain)}/url_list?limit=500"
    urlscan_url = f"https://urlscan.io/api/v1/search/?q=domain:{quote(domain)}&size=100"

    seen_urls: set[str] = set()
    urls: list[dict[str, object]] = []
    archived_sitemaps: list[str] = []
    sources_used: dict[str, int] = {}
    commands_run: list[str] = [
        f"GET {cdx_url}",
        f"GET {otx_url}",
        f"GET {urlscan_url}",
    ]

    def add_url(raw_u: str, src: str, status_hint: str | None = None) -> None:
        u = str(raw_u or "").strip()
        if not u or not u.startswith(("http://", "https://")):
            return
        p = urlparse(u)
        if not _in_scope(p.hostname or "", domain):
            return
        if u not in seen_urls and len(urls) < 10000:
            seen_urls.add(u)
            rec = _historical_url_record(u)
            rec["source"] = src
            if status_hint:
                rec["status"] = status_hint
            urls.append(rec)
            sources_used[src] = sources_used.get(src, 0) + 1

    # 1. Wayback CDX
    raw_cdx = _json(cdx_url)
    rows = raw_cdx[1:] if isinstance(raw_cdx, list) and raw_cdx else []
    for row in rows:
        if isinstance(row, list) and row:
            st = str(row[2]) if len(row) >= 3 else None
            add_url(str(row[0]), "wayback_cdx", st)

    # 2. Archived *.xml sitemaps
    raw_xml = _json(xml_cdx_url)
    for row in (raw_xml[1:] if isinstance(raw_xml, list) and raw_xml else []):
        if isinstance(row, list) and row:
            u = str(row[0]).strip()
            if _in_scope(urlparse(u).hostname or "", domain) and u not in archived_sitemaps:
                archived_sitemaps.append(u)
                add_url(u, "wayback_xml_sitemap")

    # 3. AlienVault OTX URL list
    raw_otx = _json(otx_url)
    if isinstance(raw_otx, dict):
        for item in raw_otx.get("url_list") or []:
            if isinstance(item, dict) and item.get("url"):
                add_url(str(item["url"]), "alienvault_otx")

    # 4. URLScan.io URLs
    raw_us = _json(urlscan_url)
    if isinstance(raw_us, dict):
        for item in raw_us.get("results") or []:
            page = (item or {}).get("page") or {}
            if isinstance(page, dict) and page.get("url"):
                add_url(str(page["url"]), "urlscan")

    return ToolResult(
        tool="historical_urls", status="ok" if urls else "partial",
        summary=f"{len(urls)} historical URL(s) and {len(archived_sitemaps)} archived XML sitemap(s) collected across {len(sources_used)} source(s).",
        data={
            "urls": urls[:10000],
            "archived_sitemaps": archived_sitemaps[:200],
            "sources": sources_used,
        },
        evidence=[evidence("historical_urls", f"[{url.get('source', 'archive')}] {url['url']}") for url in urls[:30]],
        command=" && ".join(commands_run),
        note="Historical URLs and archived XML sitemaps are passive observations; no archived URL is requested directly.",
    )
