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
        if tag == "a" and values.get("href"):
            self.links.append(str(values["href"]))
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
    description="Bounded same-origin GET crawl; captures links, SPA routes and forms without submission.",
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
    max_depth = min(5, max(0, int(limits.get("crawl_max_depth", ctx.option("crawl_max_depth", 2)))))
    max_pages = min(500, max(1, int(limits.get("crawl_max_pages", ctx.option("crawl_max_pages", 50)))))
    rate = float(limits.get("crawl_rate_per_second", ctx.option("crawl_rate_per_second", 2.0)))
    delay = 1 / max(rate, 0.1)
    queue: deque[tuple[str, int]] = deque([(base, 0)])
    seen: set[str] = set()
    pages: list[dict[str, object]] = []
    forms: list[dict[str, object]] = []
    spa_routes: set[str] = set()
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
        pages.append({"url": url, "path": urlparse(url).path or "/", "status": response.status_code, "depth": depth})
        if not response.ok or "html" not in (response.content_type or "").lower():
            continue
        parser = _PageParser()
        parser.feed(response.text)
        for form in parser.forms:
            action = urljoin(url, str(form["action"]))
            if _in_scope(action, origin):
                forms.append({**form, "action": urlparse(action).path or "/", "source_url": url})
        candidates = list(parser.links)
        scripts = _SCRIPT_RE.findall(response.text)
        for src in scripts[:10]:
            script_url = urljoin(url, src)
            if not _in_scope(script_url, origin):
                continue
            script = request_with_retries(script_url, method="GET", retries=0, follow_redirects=False)
            if script.ok:
                spa_routes.update(_ROUTE_RE.findall(script.text))
        if depth < max_depth:
            for href in candidates:
                candidate = urljoin(url, href)
                if _in_scope(candidate, origin):
                    queue.append((candidate.split("#", 1)[0], depth + 1))
                elif candidate.startswith(("http://", "https://")):
                    external.append(candidate)
    return ToolResult(
        tool="deep_web_crawl", status="ok" if pages else "partial",
        summary=f"Crawled {len(pages)} same-origin page(s), captured {len(forms)} form(s) and {len(spa_routes)} SPA route(s).",
        data={"pages": pages, "forms": forms, "spa_routes": sorted(spa_routes), "scope_adjacent": sorted(set(external))[:50], "limits": {"max_depth": max_depth, "max_pages": max_pages, "rate_per_second": rate}},
        evidence=[evidence("deep_web_crawl", f"GET {item['path']}: HTTP {item['status']}") for item in pages[:30]],
        command="bounded same-origin GET crawl; forms were captured only and never submitted",
    )
