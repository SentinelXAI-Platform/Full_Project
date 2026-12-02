"""Web content discovery (well-known files only).

Retrieves ``/robots.txt``, ``/sitemap.xml`` and ``/.well-known/security.txt``.
These are published, low-impact resources. Paths listed in robots.txt are
reported as *observations* that name areas of interest - they are not probed
or brute-forced.

Each resource has an independent outcome (retrieved / missing / inaccessible /
parse failure / network error) so a missing file is never confused with a
blocked request or a broken parser.
"""

from __future__ import annotations

import gzip
import re
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse

from app.net.http import request_with_retries
from app.tools.base import EffectClass, ToolContext, ToolResult, evidence
from app.tools.registry import tool

WELL_KNOWN = [
    "/robots.txt",
    "/sitemap.xml",
    "/sitemap_index.xml",
    "/sitemap-index.xml",
    "/wp-sitemap.xml",
    "/news-sitemap.xml",
    "/post-sitemap.xml",
    "/page-sitemap.xml",
    "/sitemap.txt",
    "/security.txt",
    "/.well-known/security.txt",
]

_LOC_RE = re.compile(r"(?im)^\s*Sitemap:\s*(\S+)")
_SITEMAP_LOC_RE = re.compile(r"(?is)<loc>\s*(?:<!\[CDATA\[)?(.*?)(?:\]\]>)?\s*</loc>")
_DISALLOW_RE = re.compile(r"(?im)^\s*Disallow:\s*(\S+)")
_ALLOW_RE = re.compile(r"(?im)^\s*Allow:\s*(\S+)")

_INACCESSIBLE = {401, 403, 429}
_MAX_SITEMAP_URLS = 25000
_MAX_SITEMAP_FILES = 120
_MAX_SITEMAP_DEPTH = 3


def _error_category(status: int | None, response_class: str) -> str:
    if status is None:
        return response_class
    if status == 401:
        return "auth_required"
    if status == 403:
        return "access_denied"
    if status == 429:
        return "rate_limited"
    if status == 404:
        return "not_found"
    if status >= 500:
        return "server_error"
    if 400 <= status < 500:
        return "client_error"
    return response_class


def _parse_robots(text: str) -> dict:
    return {
        "disallow": sorted(set(_DISALLOW_RE.findall(text))),
        "allow": sorted(set(_ALLOW_RE.findall(text))),
        "sitemaps": sorted(set(_LOC_RE.findall(text))),
    }


def _decode_sitemap_body(raw_text: str, raw_bytes: bytes | None = None) -> str:
    if raw_bytes and raw_bytes[:2] == b"\x1f\x8b":
        try:
            return gzip.decompress(raw_bytes).decode("utf-8", errors="ignore")
        except Exception:
            pass
    return raw_text


def _parse_sitemap(text: str) -> dict:
    stripped = (text or "").strip()
    if "<sitemapindex" in stripped.lower():
        children = [u.strip() for u in _SITEMAP_LOC_RE.findall(stripped) if u.strip()]
        return {"is_index": True, "child_sitemaps": sorted(set(children)), "urls": []}
    xml_urls = [u.strip() for u in _SITEMAP_LOC_RE.findall(stripped) if u.strip()]
    if xml_urls:
        return {"is_index": False, "child_sitemaps": [], "urls": sorted(set(xml_urls))[:_MAX_SITEMAP_URLS]}
    if "<" not in stripped:
        txt_urls = [
            line.strip()
            for line in stripped.splitlines()
            if line.strip().startswith(("http://", "https://"))
        ]
        return {"is_index": False, "child_sitemaps": [], "urls": sorted(set(txt_urls))[:_MAX_SITEMAP_URLS]}
    return {"is_index": False, "child_sitemaps": [], "urls": []}


def _parse_security_txt(text: str) -> dict:
    return {
        "fields": [
            line.strip() for line in text.splitlines() if line.strip() and not line.startswith("#")
        ][:50]
    }


def _parse(path: str, text: str) -> dict:
    if path == "/robots.txt":
        return _parse_robots(text)
    if "sitemap" in path.lower():
        return _parse_sitemap(text)
    return _parse_security_txt(text)


@tool(
    name="web_content",
    description="Fetch robots.txt / sitemap.xml / security.txt and parse hints.",
    category="CONTENT",
    effect_class=EffectClass.PASSIVE,
    capability="web_content",
    requires=("base_url",),
    profiles=("web", "full"),
    order=60,
)
def web_content(ctx: ToolContext) -> ToolResult:
    base = ctx.target.base_url.rstrip("/")
    observed_at = datetime.now(timezone.utc)
    requested = ctx.option("well_known_paths") or WELL_KNOWN
    paths: list[str] = []
    for candidate in requested:
        path = str(candidate).strip()
        if path.startswith("/") and "://" not in path and path not in paths:
            paths.append(path)
    resources: dict[str, dict] = {}
    found: dict[str, dict] = {}
    missing: list[str] = []
    inaccessible: list[str] = []
    parse_errors: list[str] = []
    errors: list[str] = []
    network_failures = 0

    for path in paths:
        url = base + path
        result = request_with_retries(url, method="GET", follow_redirects=True)
        entry: dict = {
            "url": url,
            "final_url": result.final_url,
            "status": result.status_code,
            "response_class": result.response_class.value,
            "content_type": result.content_type,
            "size": result.body_length,
            "edge_indicators": result.edge_indicators,
            "diagnostic": result.snippet(160),
            "retrieved": False,
            "redirected": bool(result.redirect_chain),
            "attempts": result.attempts,
            "retries": result.retries,
            "retry_reasons": result.retry_reasons,
            "observed_at": observed_at.isoformat(),
        }
        if result.status_code is None:
            entry["outcome"] = "network_error"
            entry["error_category"] = _error_category(None, result.response_class.value)
            entry["error"] = result.error or result.response_class.value
            errors.append(f"{path}: {entry['error']}")
            network_failures += 1
        elif result.ok:
            entry["outcome"] = "retrieved"
            entry["retrieved"] = True
            try:
                decoded_text = _decode_sitemap_body(result.text[:2_000_000], getattr(result, "body", None))
                entry.update(_parse(path, decoded_text))
                entry["parse_status"] = "ok"
            except Exception as exc:  # malformed content must not abort the tool
                entry["parse_status"] = "failed"
                entry["error_category"] = "parse_error"
                entry["parse_error"] = f"{type(exc).__name__}: {exc}"
                parse_errors.append(f"{path}: {entry['parse_error']}")
            found[path] = entry
        elif result.status_code in _INACCESSIBLE:
            entry["outcome"] = "inaccessible"
            entry["error_category"] = _error_category(result.status_code, result.response_class.value)
            entry["error"] = f"HTTP {result.status_code} access denied by the target"
            inaccessible.append(path)
        elif result.status_code == 404:
            entry["outcome"] = "missing"
            entry["error_category"] = "not_found"
            entry["error"] = "HTTP 404 not found"
            missing.append(path)
        else:
            entry["outcome"] = "http_error"
            entry["error_category"] = _error_category(result.status_code, result.response_class.value)
            entry["error"] = f"HTTP {result.status_code}"
        resources[path] = entry

    # Recursively follow every Sitemap: URL declared in robots.txt and any child <sitemapindex> files
    base_host = (urlparse(base).hostname or "").lower()
    sitemap_queue: list[tuple[str, int]] = []
    seen_sitemaps: set[str] = set()
    sitemap_files: list[dict] = []
    all_sitemap_urls: set[str] = set()

    for path, entry in found.items():
        if path == "/robots.txt":
            for sm_url in entry.get("sitemaps") or []:
                abs_sm = urljoin(base + "/", str(sm_url).strip())
                sitemap_queue.append((abs_sm, 0))
        elif "sitemap" in path.lower():
            seen_sitemaps.add(entry.get("url") or (base + path))
            sitemap_files.append({
                "url": entry.get("url") or (base + path),
                "type": "index" if entry.get("is_index") else ("txt" if path.endswith(".txt") else "urlset"),
                "status": entry.get("status"),
                "url_count": len(entry.get("urls") or []),
            })
            for u in entry.get("urls") or []:
                all_sitemap_urls.add(u)
            for child in entry.get("child_sitemaps") or []:
                sitemap_queue.append((urljoin(base + "/", str(child).strip()), 1))

    while sitemap_queue and len(seen_sitemaps) < _MAX_SITEMAP_FILES and len(all_sitemap_urls) < _MAX_SITEMAP_URLS:
        sm_url, depth = sitemap_queue.pop(0)
        if not sm_url or sm_url in seen_sitemaps or depth > _MAX_SITEMAP_DEPTH:
            continue
        sm_host = (urlparse(sm_url).hostname or "").lower()
        if base_host and sm_host != base_host and not sm_host.endswith("." + base_host):
            continue
        seen_sitemaps.add(sm_url)
        sm_res = request_with_retries(sm_url, method="GET", follow_redirects=True)
        if not sm_res.ok:
            sitemap_files.append({"url": sm_url, "type": "unreachable", "status": sm_res.status_code, "url_count": 0})
            continue
        decoded_sm = _decode_sitemap_body(sm_res.text[:4_000_000], getattr(sm_res, "body", None))
        parsed_sm = _parse_sitemap(decoded_sm)
        sitemap_files.append({
            "url": sm_url,
            "type": "index" if parsed_sm.get("is_index") else ("txt" if sm_url.lower().endswith(".txt") else "urlset"),
            "status": sm_res.status_code,
            "url_count": len(parsed_sm.get("urls") or []),
        })
        for u in parsed_sm.get("urls") or []:
            if len(all_sitemap_urls) < _MAX_SITEMAP_URLS:
                all_sitemap_urls.add(u)
        for child in parsed_sm.get("child_sitemaps") or []:
            if depth + 1 <= _MAX_SITEMAP_DEPTH:
                sitemap_queue.append((urljoin(sm_url, child), depth + 1))

    sorted_sitemap_urls = sorted(all_sitemap_urls)[:_MAX_SITEMAP_URLS]

    tested = len(paths)
    if network_failures == tested:
        status = "failed"
        summary = f"All {tested} well-known requests failed at the network layer."
    elif found and not errors and not parse_errors:
        status = "ok"
        summary = (
            f"{len(found)} well-known resource(s) retrieved; "
            f"{len(sitemap_files)} sitemap file(s), {len(sorted_sitemap_urls)} sitemap URL(s) extracted."
        )
    else:
        status = "partial"
        summary = (
            f"{len(found)}/{tested} retrieved, {len(missing)} missing, "
            f"{len(inaccessible)} inaccessible, {len(sitemap_urls := sorted_sitemap_urls)} sitemap URL(s)."
        )

    error_categories: dict[str, int] = {}
    for entry in resources.values():
        category = entry.get("error_category")
        if category:
            error_categories[category] = error_categories.get(category, 0) + 1

    evidence_items = [
        evidence(
            "web_content",
            f"{path}: HTTP {entry.get('status')} ({entry.get('size', 0)} bytes, {entry.get('outcome')})"
            + (f" [{entry.get('error_category')}]" if entry.get("error_category") else ""),
            url=entry.get("url"),
            status=entry.get("status"),
            outcome=entry.get("outcome"),
            error_category=entry.get("error_category"),
            diagnostic=entry.get("diagnostic"),
        )
        for path, entry in resources.items()
    ]
    for smf in sitemap_files[:20]:
        evidence_items.append(
            evidence(
                "web_content",
                f"Sitemap {smf['type']}: {smf['url']} -> HTTP {smf['status']} ({smf['url_count']} URLs)",
                url=smf["url"],
                status=smf["status"],
            )
        )

    return ToolResult(
        tool="web_content",
        status=status,
        summary=summary,
        data={
            "found": found,
            "resources": resources,
            "sitemap_files": sitemap_files,
            "sitemap_urls": sorted_sitemap_urls,
            "missing": missing,
            "inaccessible": inaccessible,
            "parse_errors": parse_errors,
            "errors": errors,
            "error_categories": error_categories,
            "tested": tested,
            "retrieved": len(found),
        },
        evidence=evidence_items,
        note=(
            "Absence of these files is not evidence that the site has no other content; "
            "a missing, inaccessible and unparsable resource are reported separately."
        ),
        command=f"GET {base}{{{','.join(p.lstrip('/') for p in paths)}}} + recursive sitemap follow ({len(sitemap_files)} file(s))",
    )
