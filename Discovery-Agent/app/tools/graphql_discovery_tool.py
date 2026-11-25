"""Opt-in, read-only GraphQL schema discovery."""

from __future__ import annotations

import re

import httpx

from app.runtime_auth import active_headers
from app.safety.redaction import redact_value
from app.tools.base import EffectClass, ToolContext, ToolResult, evidence
from app.tools.registry import tool

_INTROSPECTION = "query IntrospectionQuery { __schema { queryType { name } mutationType { name } types { name kind fields { name args { name } } } } }"
_OPERATION = re.compile(r"\b(?:query|mutation|fragment)\s+([A-Za-z_][A-Za-z0-9_]*)")


def _schema_summary(payload: dict) -> dict[str, object]:
    schema = (payload.get("data") or {}).get("__schema") or {}
    types = schema.get("types") or []
    operations: dict[str, list[dict[str, object]]] = {"queries": [], "mutations": []}
    for kind, root in (("queries", schema.get("queryType")), ("mutations", schema.get("mutationType"))):
        root_name = (root or {}).get("name")
        root_type = next((item for item in types if item.get("name") == root_name), {})
        operations[kind] = [{"name": field.get("name"), "args": [arg.get("name") for arg in field.get("args") or []]} for field in root_type.get("fields") or []]
    return {"types": sorted(str(item.get("name")) for item in types if item.get("name")), **operations}


@tool(name="graphql_discovery", description="Optionally query same-origin GraphQL introspection; otherwise harvest static operation names.", category="WEB", effect_class=EffectClass.READ_ONLY, capability="graphql_discovery", requires=("base_url",), profiles=("web", "full"), order=98)
def graphql_discovery(ctx: ToolContext) -> ToolResult:
    prior = ctx.option("prior_results", {}) or {}
    js = prior.get("js_endpoint_extraction", {}).get("data", {}) or {}
    enabled = bool((ctx.option("discovery_limits", {}) or {}).get("graphql_introspection", ctx.option("graphql_introspection", False)))
    endpoint = ctx.target.base_url.rstrip("/") + "/graphql"
    if not enabled:
        operations = []
        for value in js.get("operation_texts", []) or []:
            operations.extend(_OPERATION.findall(str(value)))
        return ToolResult(tool="graphql_discovery", status="partial", summary="GraphQL introspection disabled; static operation harvesting only.", data={"endpoint": "/graphql", "introspection": False, "operations": sorted(set(operations))}, command="no GraphQL request sent")
    try:
        with httpx.Client(timeout=10.0, follow_redirects=False) as client:
            response = client.post(endpoint, json={"query": _INTROSPECTION}, headers=active_headers())
        payload = response.json() if response.status_code < 400 else {}
        summary = _schema_summary(payload) if isinstance(payload, dict) else {}
        return ToolResult(tool="graphql_discovery", status="ok" if summary else "partial", summary=f"GraphQL introspection returned {len(summary.get('types', []))} type(s).", data=redact_value({"endpoint": "/graphql", "introspection": True, "status": response.status_code, "schema": summary}), evidence=[evidence("graphql_discovery", "schema introspection response")], command="POST same-origin GraphQL introspection query")
    except (httpx.HTTPError, ValueError) as exc:
        return ToolResult(tool="graphql_discovery", status="partial", summary="GraphQL introspection was unavailable.", data={"endpoint": "/graphql", "introspection": True}, error=str(exc), command="POST same-origin GraphQL introspection query")
