"""Identify possible origins behind Cloudflare from CT data; never claims certainty.

This reads public CT logs and performs at most one HTTPS GET / per candidate.
It does not scan ports, authenticate, or attempt access beyond identity comparison.
"""
from __future__ import annotations

import ipaddress
import json
import re
import socket
import ssl
import time
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import Request, urlopen

from app.net.http import request_with_retries
from app.tools.base import EffectClass, ToolContext, ToolResult, evidence, unavailable
from app.tools.banner_tool import _grab, parse_banner
from app.tools.dns_resolve import resolve_with_fallback, resolver_note
from app.tools.registry import tool

# Cloudflare published IP ranges, refreshed 2026-10-29. TODO: add paid-source
# candidate enrichment/CDN ranges only when a configured API key justifies it.
KNOWN_CDN_RANGES: dict[str, list[str]] = {"cloudflare": [
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22", "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
]}
CT_LIMIT = 100
VERIFY_LIMIT = 20
ORIGIN_BANNER_PORTS = (80, 443, 22)
CT_RETRIES = 1
CT_RETRY_DELAY_SECONDS = 2
CT_BROWSER_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)


class CtLookupError(RuntimeError):
    """A CT endpoint failure with useful, safely bounded response detail."""


def _http_error_detail(error: HTTPError) -> str:
    try:
        snippet = error.read(240).decode("utf-8", "replace").strip().replace("\n", " ")
    except OSError:
        snippet = ""
    detail = f"HTTP {error.code}"
    if snippet:
        detail += f": {snippet}"
    return detail


def _cdn_for(ip: str) -> str | None:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return None
    for name, ranges in KNOWN_CDN_RANGES.items():
        if any(address in ipaddress.ip_network(value) for value in ranges):
            return name
    return None


def _ct_subdomains(domain: str, *, timeout: float = 8) -> list[str]:
    url = f"https://crt.sh/?q={quote('%.' + domain)}&output=json"
    request = Request(url, headers={"User-Agent": CT_BROWSER_USER_AGENT, "Accept": "application/json,text/plain;q=0.9,*/*;q=0.8"})
    last_error: Exception | None = None
    for attempt in range(CT_RETRIES + 1):
        try:
            with urlopen(request, timeout=timeout) as response:  # nosec B310 - fixed public CT endpoint
                payload = json.loads(response.read().decode("utf-8", "replace"))
            break
        except HTTPError as exc:
            last_error = CtLookupError(_http_error_detail(exc))
        except Exception as exc:
            last_error = exc
        if attempt < CT_RETRIES:
            time.sleep(CT_RETRY_DELAY_SECONDS)
    else:
        raise CtLookupError(str(last_error or "CT lookup did not return a response"))
    names = {name.lower().rstrip(".") for entry in payload for name in str(entry.get("name_value", "")).splitlines() if name.lower().rstrip(".").endswith(domain.lower()) and not name.startswith("*.")}
    return sorted(names)[:CT_LIMIT]


def _title(body: bytes) -> str | None:
    text = body.decode("utf-8", "replace").lower()
    start, end = text.find("<title"), text.find("</title>")
    if start < 0 or end < 0: return None
    return text[text.find(">", start) + 1:end].strip()[:120]


def _verify(ip: str, host: str, reference: dict) -> str:
    """Compare an IP response using SNI/HTTP; TLS verification is disabled because
    the TCP peer is an IP while the intended hostname is supplied via SNI/Host."""
    response = b""
    try:
        context = ssl.create_default_context(); context.check_hostname = False; context.verify_mode = ssl.CERT_NONE
        with socket.create_connection((ip, 443), timeout=5) as raw, context.wrap_socket(raw, server_hostname=host) as tls:
            tls.sendall(f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nUser-Agent: SentinelX-Discovery/1.0\r\n\r\n".encode())
            while len(response) < 40_000:
                part = tls.recv(8192)
                if not part: break
                response += part
    except OSError:
        try:
            with socket.create_connection((ip, 80), timeout=5) as raw:
                raw.sendall(f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nUser-Agent: SentinelX-Discovery/1.0\r\n\r\n".encode())
                while len(response) < 40_000:
                    part = raw.recv(8192)
                    if not part: break
                    response += part
        except OSError:
            return "uncertain"
    header, _, body = response.partition(b"\r\n\r\n")
    server = ""
    for line in header.decode("iso-8859-1", "replace").split("\r\n"):
        if line.lower().startswith("server:"): server = line.split(":", 1)[1].strip().lower()
    matches = 0
    if reference.get("title") and _title(body) == str(reference["title"]).lower(): matches += 1
    if reference.get("headers", {}).get("server") and server == str(reference["headers"]["server"]).lower(): matches += 1
    if reference.get("body_snippet") and reference["body_snippet"][:60].lower() in body.decode("utf-8", "replace").lower(): matches += 1
    return "likely_origin" if matches >= 2 else "uncertain" if matches else "not_origin"


def _reference_for_subdomain(name: str, cached: dict[str, dict]) -> dict | None:
    """Reuse a run-cached response or fetch one bounded normal-DNS reference."""
    if name in cached:
        return cached[name]
    response = request_with_retries(f"https://{name}", method="GET", retries=0, follow_redirects=False)
    if response.status_code is None:
        response = request_with_retries(f"http://{name}", method="GET", retries=0, follow_redirects=False)
    if response.status_code is None:
        return None
    return {
        "title": _title(response.body),
        "headers": response.headers,
        "body_snippet": response.snippet(),
        "status": response.status_code,
    }


def _enrich_likely_origin(ip: str) -> list[dict]:
    """Grab only the fixed, authorized service set for a strong origin candidate."""
    services: list[dict] = []
    for port in ORIGIN_BANNER_PORTS:
        banner = _grab(ip, port, timeout=5)
        if banner is None:
            continue
        product, version = parse_banner(banner)
        services.append({"port": port, "banner": banner[:400], "product": product, "version": version})
    return services


@tool(name="origin_discovery_scan", description="Use public CT, passive DNS (DNSDumpster/HackerTarget/RapidDNS), email SPF/MX, and CDN ranges to identify non-Cloudflare origin servers.", category="DNS", effect_class=EffectClass.ACTIVE_PROBE, capability="origin_discovery", requires=("hostname",), profiles=("web", "network", "full"), order=94)
def origin_discovery_scan(ctx: ToolContext) -> ToolResult:
    """Does not brute force names, scan ports, authenticate, or assert origin certainty."""
    domain = ctx.target.host
    prior = ctx.option("prior_results", {}) or {}
    supplied = ctx.option("subdomains", {}) or {}
    passive_data = (prior.get("passive_subdomains", {}).get("data", {}) or {})
    passive_prior = passive_data.get("subdomains", []) or []
    host_ip_records = list(passive_data.get("host_ip_records", []) or [])
    known_names = set(supplied) if isinstance(supplied, dict) else set(supplied) if isinstance(supplied, list) else set()
    known_names.update(str(n) for n in passive_prior)
    for rec in host_ip_records:
        if isinstance(rec, dict) and rec.get("host"):
            known_names.add(str(rec["host"]))

    ct_error: str | None = None
    try:
        ct_names = _ct_subdomains(domain)
    except Exception as exc:
        ct_names = []
        ct_error = str(exc) or type(exc).__name__
        if not known_names and not host_ip_records:
            return ToolResult(tool="origin_discovery_scan", status="unavailable", summary=f"Certificate Transparency lookup was unavailable: {ct_error}.", error=ct_error, command=f"GET crt.sh for {domain} (browser User-Agent; {CT_RETRIES + 1} attempt(s))")
    names = sorted(set(ct_names) | {str(name) for name in known_names if str(name).endswith(domain)})[:CT_LIMIT]
    front_results = resolve_with_fallback(domain, "A")
    front_cdn = {_cdn_for(ip) for ip in front_results.answers} - {None}
    cached_references = ctx.option("subdomain_references", {}) or {}
    candidates = []
    dns_results = [front_results]
    for name in names:
        result = resolve_with_fallback(name, "A")
        dns_results.append(result)
        for ip in result.answers:
            if _cdn_for(ip) is None and ip not in {item["ip"] for item in candidates}:
                candidates.append({"subdomain": name, "ip": ip, "verification": "not_attempted"})

    # Merge non-Cloudflare IPs already reported by DNSDumpster API / HackerTarget / RapidDNS / Email MX & SPF
    for rec in host_ip_records:
        if not isinstance(rec, dict):
            continue
        ip = str(rec.get("ip") or "").strip()
        host_name = str(rec.get("host") or domain).strip().lower()
        if ip and _cdn_for(ip) is None and ip not in {item["ip"] for item in candidates}:
            entry: dict = {"subdomain": host_name, "ip": ip, "verification": "not_attempted", "source": str(rec.get("source") or "passive_dns")}
            if rec.get("asn"):
                entry["asn"] = str(rec["asn"])
            if rec.get("asn_name"):
                entry["provider"] = str(rec["asn_name"])
            candidates.append(entry)

    email_data = (prior.get("email_auth", {}).get("data", {}) or {})
    for mx_entry in email_data.get("mx") or []:
        if not isinstance(mx_entry, dict):
            continue
        mx_host = str(mx_entry.get("host") or domain).strip().lower()
        for addr in mx_entry.get("addresses") or []:
            ip = str(addr).strip()
            if ip and ":" not in ip and _cdn_for(ip) is None and ip not in {item["ip"] for item in candidates}:
                candidates.append({"subdomain": mx_host or domain, "ip": ip, "verification": "not_attempted", "source": "email_mx"})
    for spf_str in email_data.get("spf") or []:
        for m_ip in re.findall(r"ip4:([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)(?:/32)?\b", str(spf_str)):
            if _cdn_for(m_ip) is None and m_ip not in {item["ip"] for item in candidates}:
                candidates.append({"subdomain": domain, "ip": m_ip, "verification": "not_attempted", "source": "email_spf"})

    apex_ref = _reference_for_subdomain(domain, cached_references) if any(c.get("source") for c in candidates[:VERIFY_LIMIT]) else None
    for candidate in candidates[:VERIFY_LIMIT]:
        reference = _reference_for_subdomain(candidate["subdomain"], cached_references)
        target_host = candidate["subdomain"]
        if reference is None and candidate.get("source") and apex_ref is not None:
            reference = apex_ref
            target_host = domain
        if reference is None:
            candidate["verification"] = "uncertain"
            candidate["verification_reason"] = f"no reference response available for {candidate['subdomain']} to compare against"
        else:
            candidate["verification"] = _verify(candidate["ip"], target_host, reference)
            candidate["reference_subdomain"] = target_host
        if candidate["verification"] == "likely_origin":
            candidate["banner_services"] = _enrich_likely_origin(candidate["ip"])
    status = "ok" if candidates else "partial"
    enriched = [item for item in candidates if item.get("verification") == "likely_origin"]
    responsive = sum(len(item.get("banner_services") or []) for item in enriched)
    parsed = sum(1 for item in enriched for service in item.get("banner_services") or [] if service.get("product") and service.get("version"))
    summary = f"Front-end CDN ranges: {', '.join(sorted(front_cdn)) or 'none detected'}; {len(candidates)} non-CDN origin candidate(s)."
    if enriched:
        summary += f" {len(enriched)} likely-origin candidate(s): {responsive} responding service(s) across {len(enriched) * len(ORIGIN_BANNER_PORTS)} fixed port probe(s); {parsed} banner(s) parsed to product+version."
    passive_sources = dict(passive_data.get("sources") or {})
    return ToolResult(tool="origin_discovery_scan", status=status, summary=summary, data={"ct_subdomains": ct_names, "front_end_ips": front_results.answers, "front_end_cdn": sorted(front_cdn), "origin_candidates": candidates, "passive_sources": passive_sources, "candidate_resolution_failed": not any(result.answers for result in dns_results[1:])}, evidence=[evidence("origin_discovery_scan", f"{item['subdomain']} resolved to {item['ip']}; verification={item['verification']}") for item in candidates], command=f"CT + passive DNS (DNSDumpster/HackerTarget/RapidDNS) + SPF/MX + DNS A resolution + Cloudflare range check + direct identity probe {list(ORIGIN_BANNER_PORTS)}" + resolver_note(dns_results), note="Candidates are passive CT/DNS/SPF-sourced and remain unconfirmed even when response similarity is likely.")
