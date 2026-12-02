"""Bounded Web discovery collectors for explicitly authorized targets."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urljoin, urlparse

from app.net.http import request_with_retries, safe_url_origin
from app.tools.base import EffectClass, ToolContext, ToolResult, evidence
from app.tools.registry import tool

_API_DOC_PATHS = ("/openapi.json", "/swagger.json", "/api-docs", "/v3/api-docs", "/graphql")
_DEFAULT_WORDS = (
    "admin", "administrator", "login", "api", "api/v1", "graphql", "swagger",
    "assets", "backup", "backups", "config", "dashboard", "docs", "uploads",
    "phpinfo", "server-status", "test", "staging", "console", ".git/HEAD", ".env",
)
_DEFAULT_EXTENSIONS = ("", ".json", ".txt", ".php", ".bak")


def _same_origin(url: str, base: str) -> bool:
    return safe_url_origin(url) == safe_url_origin(base)


@tool(
    name="api_surface_discovery",
    description="Check conventional same-origin OpenAPI/Swagger/GraphQL surface paths.",
    category="WEB",
    effect_class=EffectClass.PASSIVE,
    capability="api_surface_discovery",
    requires=("base_url",),
    profiles=("web", "full"),
    order=94,
)
def api_surface_discovery(ctx: ToolContext) -> ToolResult:
    base = ctx.target.base_url.rstrip("/")
    findings: list[dict] = []
    parameters: set[str] = set()
    for path in _API_DOC_PATHS:
        response = request_with_retries(base + path, method="GET", retries=0, follow_redirects=False)
        if response.status_code is None or response.status_code >= 400:
            continue
        item = {"path": path, "status": response.status_code, "content_type": response.content_type}
        if path != "/graphql":
            try:
                payload = __import__("json").loads(response.text)
                paths = payload.get("paths", {}) if isinstance(payload, dict) else {}
                item["documented_paths"] = sorted(paths.keys())[:250] if isinstance(paths, dict) else []
                item["operations"] = []
                for declared_path, description in paths.items() if isinstance(paths, dict) else []:
                    for method, operation in description.items() if isinstance(description, dict) else []:
                        if str(method).lower() not in {"get", "post", "put", "patch", "delete"} or not isinstance(operation, dict):
                            continue
                        fields: list[str] = []
                        content_type = None
                        for content_type, media in (operation.get("requestBody", {}).get("content", {}) or {}).items():
                            schema = (media or {}).get("schema", {}) or {}
                            fields.extend((schema.get("properties") or {}).keys())
                        item["operations"].append({"path": declared_path, "method": str(method).upper(), "parameters": [], "body_shape": {"content_type": content_type, "fields": sorted(set(fields))} if fields else {}})
                        for parameter in operation.get("parameters", []) if isinstance(operation, dict) else []:
                            if isinstance(parameter, dict) and parameter.get("name"):
                                parameters.add(str(parameter["name"]))
                                item["operations"][-1]["parameters"].append(str(parameter["name"]))
            except (TypeError, ValueError):
                item["documented_paths"] = []
        findings.append(item)
    return ToolResult(
        tool="api_surface_discovery", status="ok" if findings else "partial",
        summary=f"{len(findings)} API surface document/endpoint(s) observed.",
        data={"surfaces": findings, "parameters": sorted(parameters)},
        evidence=[evidence("api_surface_discovery", f"{item['path']}: HTTP {item['status']}") for item in findings],
        command=f"GET {base}{{{','.join(_API_DOC_PATHS)}}}",
        note="No API operation, GraphQL introspection, or mutation request is sent.",
    )


@tool(
    name="content_discovery",
    description="Bounded, same-origin content discovery with wordlist, extensions, Wayback paths and one-level recursion.",
    category="CONTENT",
    effect_class=EffectClass.ACTIVE_PROBE,
    capability="content_discovery",
    requires=("base_url",),
    profiles=("web", "full"),
    order=95,
)
def content_discovery(ctx: ToolContext) -> ToolResult:
    base = ctx.target.base_url.rstrip("/")
    words = tuple(ctx.option("dir_wordlist", _DEFAULT_WORDS))[:50]
    extensions = tuple(ctx.option("dir_extensions", _DEFAULT_EXTENSIONS))[:10]
    recursion = bool(ctx.option("dir_recursion", False))
    candidates_map: dict[str, None] = {}
    for word in words:
        w = str(word).lstrip("/")
        if "." in w or "/" in w:
            candidates_map.setdefault(f"/{w}", None)
        else:
            for extension in extensions:
                candidates_map.setdefault(f"/{w}{extension}", None)
    prior = ctx.option("prior_results", {}) or {}
    for item in ((prior.get("historical_urls", {}).get("data", {}) or {}).get("urls", []) or [])[:40]:
        raw_u = item.get("url") if isinstance(item, dict) else str(item)
        p = urlparse(str(raw_u)).path
        if p and p != "/":
            candidates_map.setdefault(p, None)
    candidates = list(candidates_map.keys())[:100]

    def probe(path: str) -> tuple[str, int | None, str | None]:
        result = request_with_retries(urljoin(base + "/", path), method="GET", retries=0, follow_redirects=False)
        return path, result.status_code, result.content_type

    found: list[dict] = []
    with ThreadPoolExecutor(max_workers=min(12, max(1, len(candidates)))) as pool:
        futures = [pool.submit(probe, path) for path in candidates]
        for future in as_completed(futures):
            path, status, content_type = future.result()
            if status is not None and status not in {401, 403, 404} and status < 500:
                found.append({"path": path, "status": status, "content_type": content_type})
    # Recursion is deliberately one depth and only uses a successful directory.
    if recursion:
        directories = [item["path"].rstrip("/") for item in found if item["path"].endswith("/")][:10]
        for directory in directories:
            for word in words[:10]:
                path, status, content_type = probe(f"{directory}/{word}")
                if status is not None and status not in {401, 403, 404} and status < 500:
                    found.append({"path": path, "status": status, "content_type": content_type, "depth": 1})
    found.sort(key=lambda item: item["path"])
    return ToolResult(
        tool="content_discovery", status="ok" if found else "partial",
        summary=f"{len(found)} content path(s) observed from {len(candidates)} bounded requests.",
        data={"paths": found, "word_count": len(words), "extensions": list(extensions), "recursion": recursion},
        evidence=[evidence("content_discovery", f"{item['path']}: HTTP {item['status']}") for item in found[:30]],
        command=f"GET {base}/<wordlist> ({len(candidates)} requests, {len(extensions)} extensions, recursion={recursion})",
        note="Only the selected wordlist/extensions are probed; recursion is capped at one level.",
    )


@tool(
    name="vhost_enumeration",
    description="Probe user-supplied in-scope virtual-host labels against the authorized origin.",
    category="WEB",
    effect_class=EffectClass.ACTIVE_PROBE,
    capability="vhost_enumeration",
    requires=("hostname",),
    profiles=("full",),
    order=96,
)
def vhost_enumeration(ctx: ToolContext) -> ToolResult:
    labels = [str(value).strip().lower() for value in ctx.option("vhost_labels", [])][:30]
    if not labels:
        return ToolResult(tool="vhost_enumeration", status="partial", summary="No user-supplied virtual-host labels selected.")
    domain = ctx.target.host
    base = ctx.target.base_url
    findings = []
    for label in labels:
        host = f"{label}.{domain}"
        response = request_with_retries(base, headers={"Host": host}, retries=0, follow_redirects=False)
        if response.status_code is not None:
            findings.append({"host": host, "status": response.status_code, "title_hint": response.snippet(80)})
    return ToolResult(
        tool="vhost_enumeration", status="ok" if findings else "partial",
        summary=f"{len(findings)} virtual-host response(s) observed.",
        data={"responses": findings},
        evidence=[evidence("vhost_enumeration", f"{item['host']}: HTTP {item['status']}") for item in findings],
        command="GET authorized origin with selected Host headers",
        note="Only labels supplied in the run options are used; this does not discover or probe external domains.",
    )
