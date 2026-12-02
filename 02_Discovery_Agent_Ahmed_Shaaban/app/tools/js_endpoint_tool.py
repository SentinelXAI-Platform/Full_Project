"""Static, same-origin JavaScript endpoint and parameter extraction.

Discovered strings are observations only: this collector never requests an
extracted endpoint and never stores a matched credential value.
"""

from __future__ import annotations

import re
from urllib.parse import parse_qsl, urljoin

from app.net.http import request_with_retries, safe_url_origin
from app.tools.base import EffectClass, ToolContext, ToolResult, evidence
from app.tools.registry import tool

MAX_JS_FILES = 40
MAX_JS_BYTES = 4_000_000
_PATH_RE = re.compile(r"[\"']((?:/api/|/v[0-9]+/|/graphql|/rest/|/admin/|/auth/|/internal/)[A-Za-z0-9_./{}?=&-]*)[\"']", re.I)
_CALL_RE = re.compile(r"(?:fetch|axios\.(?:get|post|put|delete))\s*\(\s*[\"']([^\"']+)[\"']", re.I)
_FETCH_RE = re.compile(r"fetch\s*\(\s*[\"']([^\"']+)[\"']\s*,\s*\{([^}]*)\}", re.I | re.S)
_METHOD_RE = re.compile(r"method\s*:\s*[\"'](GET|POST|PUT|PATCH|DELETE)[\"']", re.I)
_BODY_FIELDS_RE = re.compile(r"(?:body|data)\s*:\s*(?:JSON\.stringify\s*\()?\s*\{([^}]*)\}", re.I | re.S)
_FIELD_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_-]{0,80})\s*:")
_STREAM_RE = re.compile(r"(?:new\s+WebSocket\s*\(\s*[\"']|new\s+EventSource\s*\(\s*[\"']|fetch\s*\(\s*[\"'])((?:wss?|https?)://[^\"']+|/[^\"']+)", re.I)
_GQL_RE = re.compile(r"[\"']\s*(?:query|mutation)\b", re.I)
_PARAM_RE = re.compile(r"(?:[?&]|params\s*:\s*\{)\s*([A-Za-z_][A-Za-z0-9_.-]{0,80})\s*(?:=|:)")
_SECRET_RE = re.compile(r"(?i)\b(api[_-]?key|token|secret|password|bearer)\b\s*[:=]\s*[\"']?[^\s,;\"']+")


def _same_origin(url: str, origin: str) -> bool:
    return safe_url_origin(url) == origin


@tool(
    name="js_endpoint_extraction",
    description="Extract literal API routes and parameter names from bounded same-origin JavaScript.",
    category="WEB",
    effect_class=EffectClass.READ_ONLY,
    capability="js_endpoint_extraction",
    requires=("base_url",),
    profiles=("web", "full"),
    order=98,
)
def js_endpoint_extraction(ctx: ToolContext) -> ToolResult:
    prior = ctx.option("prior_results", {}) or {}
    http = prior.get("http_posture", {}).get("data", {}) or {}
    crawl = prior.get("deep_web_crawl", {}).get("data", {}) or {}
    base = ctx.target.base_url.rstrip("/")
    origin = safe_url_origin(base)
    scripts = list(dict.fromkeys(list(http.get("scripts", []) or []) + list(crawl.get("script_urls", []) or [])))
    fetched_urls: list[str] = []
    seen_script_urls: set[str] = set()
    paths: set[str] = set()
    parameters: set[str] = set()
    graphql = False
    calls: list[dict[str, object]] = []
    streams: set[str] = set()
    fetched = total = secret_markers = 0

    for src in scripts:
        if fetched >= MAX_JS_FILES or total >= MAX_JS_BYTES:
            break
        url = urljoin(base + "/", str(src))
        if not _same_origin(url, origin) or url in seen_script_urls:
            continue
        seen_script_urls.add(url)
        response = request_with_retries(url, method="GET", retries=0, follow_redirects=False)
        if response.status_code is None or total + len(response.body) > MAX_JS_BYTES:
            continue
        fetched += 1
        fetched_urls.append(url)
        total += len(response.body)
        text = response.text
        paths.update(_PATH_RE.findall(text))
        paths.update(path for path in _CALL_RE.findall(text) if path.startswith("/"))
        for path, options in _FETCH_RE.findall(text):
            method_match = _METHOD_RE.search(options)
            body_match = _BODY_FIELDS_RE.search(options)
            fields = sorted(set(_FIELD_RE.findall(body_match.group(1)))) if body_match else []
            calls.append({"path": path, "method": (method_match.group(1).upper() if method_match else "GET"), "body_shape": {"content_type": "application/json", "fields": fields} if fields else {}})
        for stream in _STREAM_RE.findall(text):
            streams.add(stream)
        parameters.update(_PARAM_RE.findall(text))
        for path in list(paths):
            parameters.update(name for name, _ in parse_qsl(path.partition("?")[2], keep_blank_values=True))
        graphql = graphql or bool(_GQL_RE.search(text)) or any("/graphql" in path.lower() for path in paths)
        # Only retain the count and marker type; a matched value is never copied.
        secret_markers += len(_SECRET_RE.findall(text))

    cleaned = sorted({path.split("?", 1)[0] for path in paths if path.startswith("/")})
    return ToolResult(
        tool="js_endpoint_extraction",
        status="ok" if fetched else "partial",
        summary=f"{len(cleaned)} literal route(s), {len(parameters)} parameter name(s) from {fetched} same-origin JavaScript file(s).",
        data={
            "paths": cleaned,
            "parameters": sorted(parameters)[:500],
            "graphql_detected": graphql,
            "calls": calls[:500],
            "streaming_urls": sorted(streams)[:100],
            "secret_markers_redacted": secret_markers,
            "files_fetched": fetched,
            "bytes_fetched": total,
            "limits": {"files": MAX_JS_FILES, "bytes": MAX_JS_BYTES},
        },
        evidence=[evidence("js_endpoint_extraction", f"static route: {path}") for path in cleaned[:30]],
        command=(f"GET {', '.join(fetched_urls[:5])}" + (f" (+{len(fetched_urls)-5} more JS files)" if len(fetched_urls) > 5 else "")) if fetched_urls else f"GET {base} (no same-origin JS scripts listed)",
        note="Routes and parameters are source-declared only; credential-like values are counted but never retained.",
    )
