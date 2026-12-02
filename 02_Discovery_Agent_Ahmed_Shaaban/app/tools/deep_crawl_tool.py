"""Bounded in-app web crawler used by both anonymous and authenticated runs.

It performs GET requests only. Forms are parsed as declarations and are never
submitted. The active runtime auth context is supplied by the shared HTTP
client, so credentials do not enter this tool's output or state.
"""

from __future__ import annotations

import re
import time
from collections import deque
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

from app.net.http import request_with_retries, safe_url_origin
from app.tools.base import EffectClass, ToolContext, ToolResult, evidence
from app.tools.registry import tool

_ROUTE_RE = re.compile(r"(?:path|route)\s*[:=]\s*[\"'](/[^\"'\s,}]+)", re.I)
_SCRIPT_RE = re.compile(r"<script[^>]+src=[\"']([^\"']+)", re.I)


class _PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links: list[str] = []
        self.forms: list[dict[str, object]] = []
        self._form: dict[str, object] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = dict(attrs)
        if tag in {"a", "area", "link"} and values.get("href"):
            rel = str(values.get("rel") or "").lower()
            if tag != "link" or not any(skip in rel for skip in ("icon", "stylesheet", "manifest")):
                self.links.append(str(values["href"]))
        elif tag in {"iframe", "frame"} and values.get("src"):
            self.links.append(str(values["src"]))
        elif tag in {"button", "form"} and values.get("action"):
            self.links.append(str(values["action"]))
        if tag == "form":
            self._form = {"action": str(values.get("action") or "/"), "method": str(values.get("method") or "GET").upper(), "inputs": []}
        elif tag in {"input", "textarea", "select"} and self._form is not None and values.get("name"):
            self._form["inputs"].append({"name": str(values["name"]), "type": str(values.get("type") or tag)})

    def handle_endtag(self, tag: str) -> None:
        if tag == "form" and self._form is not None:
            self.forms.append(self._form)
            self._form = None


def _in_scope(url: str, origin: str) -> bool:
    return safe_url_origin(url) == origin


@tool(
    name="deep_web_crawl",
    description="Thorough same-origin GET crawl seeded from root, sitemap URLs & discovered paths; captures links, SPA routes, JS scripts and forms without submission.",
    category="WEB",
    effect_class=EffectClass.READ_ONLY,
    capability="deep_web_crawl",
    requires=("base_url",),
    profiles=("web", "full"),
    order=97,
)
def deep_web_crawl(ctx: ToolContext) -> ToolResult:
    base = ctx.target.base_url.rstrip("/") + "/"
    origin = safe_url_origin(base)
    limits = ctx.option("discovery_limits", {}) or {}
    max_depth = min(6, max(0, int(limits.get("crawl_max_depth", ctx.option("crawl_max_depth", 3)))))
    max_pages = min(2000, max(1, int(limits.get("crawl_max_pages", ctx.option("crawl_max_pages", 250)))))
    rate = float(limits.get("crawl_rate_per_second", ctx.option("crawl_rate_per_second", 8.0)))
    delay = 1 / max(rate, 0.1)

    seed_urls: list[str] = [base]
    prior = ctx.option("prior_results", {}) or {}
    wc_data = (prior.get("web_content") or {}).get("data") or {}
    for sm_u in (wc_data.get("sitemap_urls") or [])[:500]:
        absu = urljoin(base, str(sm_u))
        if _in_scope(absu, origin) and absu not in seed_urls:
            seed_urls.append(absu)
    for item in ((prior.get("content_discovery") or {}).get("data") or {}).get("paths") or []:
        p = item.get("path") if isinstance(item, dict) else str(item)
        if p:
            absu = urljoin(base, str(p))
            if _in_scope(absu, origin) and absu not in seed_urls:
                seed_urls.append(absu)

    queue: deque[tuple[str, int]] = deque((u, 0) for u in seed_urls)
    seen: set[str] = set()
    pages: list[dict[str, object]] = []
    forms: list[dict[str, object]] = []
    spa_routes: set[str] = set()
    script_urls: list[str] = []
    seen_scripts: set[str] = set()
    parameterized_urls: set[str] = set()
    external: list[str] = []
    last_request = 0.0

    while queue and len(pages) < max_pages:
        url, depth = queue.popleft()
        if url in seen or not _in_scope(url, origin):
            continue
        seen.add(url)
        wait = delay - (time.monotonic() - last_request)
        if wait > 0:
            time.sleep(wait)
        response = request_with_retries(url, method="GET", retries=0, follow_redirects=False)
        last_request = time.monotonic()
        parsed_u = urlparse(url)
        if parsed_u.query:
            parameterized_urls.add(url)
        pages.append({"url": url, "path": parsed_u.path or "/", "query": parsed_u.query or "", "status": response.status_code, "depth": depth})
        if not response.ok or "html" not in (response.content_type or "").lower():
            continue
        parser = _PageParser()
        parser.feed(response.text)
        for form in parser.forms:
            action = urljoin(url, str(form["action"]))
            if _in_scope(action, origin):
                forms.append({**form, "action": urlparse(action).path or "/", "source_url": url})
                if str(form.get("method", "GET")).upper() == "GET" and form.get("inputs"):
                    q = "&".join(f"{inp['name']}=test" for inp in form["inputs"] if inp.get("name"))
                    if q:
                        parameterized_urls.add(f"{action.split('?')[0]}?{q}")
        candidates = list(parser.links)
        spa_routes.update(_ROUTE_RE.findall(response.text))
        scripts = _SCRIPT_RE.findall(response.text)
        for src in scripts[:25]:
            script_url = urljoin(url, src)
            if not _in_scope(script_url, origin):
                continue
            if script_url not in seen_scripts and len(script_urls) < 60:
                seen_scripts.add(script_url)
                script_urls.append(script_url)
                script = request_with_retries(script_url, method="GET", retries=0, follow_redirects=False)
                if script.ok:
                    spa_routes.update(_ROUTE_RE.findall(script.text))
        if depth < max_depth:
            for href in candidates:
                candidate = urljoin(url, href)
                if _in_scope(candidate, origin):
                    clean_cand = candidate.split("#", 1)[0]
                    if urlparse(clean_cand).query:
                        parameterized_urls.add(clean_cand)
                    queue.append((clean_cand, depth + 1))
                elif candidate.startswith(("http://", "https://")):
                    external.append(candidate)
    return ToolResult(
        tool="deep_web_crawl", status="ok" if pages else "partial",
        summary=f"Crawled {len(pages)} same-origin page(s) (depth<={max_depth}), captured {len(forms)} form(s), {len(script_urls)} JS script(s), and {len(spa_routes)} SPA route(s).",
        data={
            "pages": pages,
            "forms": forms,
            "spa_routes": sorted(spa_routes),
            "script_urls": script_urls,
            "parameterized_urls": sorted(parameterized_urls)[:1000],
            "scope_adjacent": sorted(set(external))[:100],
            "limits": {"max_depth": max_depth, "max_pages": max_pages, "rate_per_second": rate},
        },
        evidence=[evidence("deep_web_crawl", f"GET {item['path']}: HTTP {item['status']}") for item in pages[:40]],
        command=f"GET BFS crawl {base} (depth<={max_depth}, max_pages={max_pages}, seeds={len(seed_urls)}, rate={rate}/s)",
    )
