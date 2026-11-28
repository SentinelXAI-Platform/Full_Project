from __future__ import annotations

from types import SimpleNamespace

from app.agents.authenticated import run_multi_role_authenticated_discovery
from app.contracts.discovery import (
    AssetInventory, AuthSessionConfig, AuthenticationType, CommonOutput,
    DiscoveryArtifacts, DiscoveryResult, EndpointRecord, RuntimeBinding, WebAssetInventory,
)
from app.safety.redaction import redact_value
from app.tools.domain_discovery_tool import _historical_url_record
from app.tools.graphql_discovery_tool import _schema_summary
from app.tools.js_endpoint_tool import _FETCH_RE, _METHOD_RE, _STREAM_RE


def test_historical_parameter_values_are_bounded_and_token_redacted() -> None:
    record = _historical_url_record("https://local.test/a?id=42&token=CANARY-RAW-TOKEN")
    assert record["parameter_values"]["id"] == ["42"]
    assert record["parameter_values"]["token"] == ["[REDACTED]"]
    assert "CANARY-RAW-TOKEN" not in repr(redact_value(record))


def test_static_js_detects_method_body_and_streaming_urls() -> None:
    text = "fetch('/api/users', {method: 'PATCH', body: JSON.stringify({name: x, enabled: y})}); new WebSocket('wss://local.test/socket'); new EventSource('/events');"
    path, options = _FETCH_RE.findall(text)[0]
    assert path == "/api/users" and _METHOD_RE.search(options).group(1).upper() == "PATCH"
    assert {"wss://local.test/socket", "/events"}.issubset(set(_STREAM_RE.findall(text)))


def test_graphql_introspection_schema_summary() -> None:
    summary = _schema_summary({"data": {"__schema": {"queryType": {"name": "Query"}, "mutationType": {"name": "Mutation"}, "types": [{"name": "Query", "fields": [{"name": "viewer", "args": [{"name": "id"}]}]}, {"name": "Mutation", "fields": [{"name": "save", "args": [{"name": "input"}]}]}]}}})
    assert summary["queries"] == [{"name": "viewer", "args": ["id"]}]
    assert summary["mutations"] == [{"name": "save", "args": ["input"]}]


def test_deep_crawl_stays_in_scope_and_captures_form_without_submission(monkeypatch) -> None:
    from app.net.http import HttpResult
    from app.safety.authorization import normalize_target
    from app.tools.base import ToolContext
    from app.tools.deep_crawl_tool import deep_web_crawl

    def response(url, **_kwargs):
        if url.endswith("app.js"):
            return HttpResult(url=url, status_code=200, content_type="application/javascript", body=b"const route = '/spa-area';")
        return HttpResult(url=url, status_code=200, content_type="text/html", body=b'<a href="/inside">inside</a><a href="https://outside.test/no">outside</a><script src="/app.js"></script><form method="post" action="/save"><input name="title"><input name="token"></form>')

    monkeypatch.setattr("app.tools.deep_crawl_tool.request_with_retries", response)
    result = deep_web_crawl(ToolContext(target=normalize_target("https://local.test"), scan_id="local", options={"crawl_max_pages": 3, "crawl_max_depth": 1, "crawl_rate_per_second": 20}))
    assert result.data["forms"][0]["method"] == "POST"
    assert {item["name"] for item in result.data["forms"][0]["inputs"]} == {"title", "token"}
    assert "/spa-area" in result.data["spa_routes"]
    assert result.data["scope_adjacent"] == ["https://outside.test/no"]


def test_local_lab_policy_excludes_public_osint_collectors() -> None:
    import app.tools  # noqa: F401
    from app.agents.nodes import _local_policy_specs
    from app.safety.authorization import normalize_target
    from app.tools.base import ToolContext
    from app.tools.registry import specs_for_profile

    ctx = ToolContext(target=normalize_target("http://localhost:3000"), scan_id="local")
    allowed, skipped = _local_policy_specs(specs_for_profile("web"), ctx)
    names = {item.name for item in allowed}
    assert "origin_discovery_scan" in skipped
    assert "origin_discovery_scan" not in names
    assert "deep_web_crawl" in names


def test_multi_role_matrix_flags_lower_role_access(monkeypatch) -> None:
    from app.agents import authenticated
    from app.contracts import default_discovery_input

    inp = default_discovery_input("https://local.test", consent=True, profile="web")
    monkeypatch.setattr(authenticated, "validate_session", lambda **kw: SimpleNamespace(validated=True, notes=[], model_copy=lambda **_: None))
    monkeypatch.setattr(authenticated, "register", lambda *_: None)
    monkeypatch.setattr(authenticated, "clear", lambda *_: None)
    monkeypatch.setattr(authenticated, "get", lambda *_: SimpleNamespace(expired=False))

    calls = 0
    def run(input_value, **_kwargs):
        nonlocal calls
        calls += 1
        label = ["unauth", "user", "admin"][calls - 1]
        status = {"unauth": 401, "user": 200, "admin": 403}[label]
        endpoint = EndpointRecord(endpoint_id="endpoint:admin", application_id="app", path="/admin-only", method="GET", status=status)
        result = DiscoveryResult(runtime=RuntimeBinding(workspace_id="w", run_id=input_value.common.run_id, environment_id="e"), output=CommonOutput(status="DONE", concise_rationale="ok"), inventory=AssetInventory(), web_inventory=WebAssetInventory(endpoints=[endpoint]), artifacts=DiscoveryArtifacts())
        return result, {}

    sessions = [
        (AuthSessionConfig(target="https://local.test", label="user", privilege_rank=1, auth_type=AuthenticationType.BEARER), {"Authorization": "Bearer USER"}),
        (AuthSessionConfig(target="https://local.test", label="admin", privilege_rank=2, auth_type=AuthenticationType.BEARER), {"Authorization": "Bearer ADMIN"}),
    ]
    _, result, _ = run_multi_role_authenticated_discovery(inp, profile="web", sessions=sessions, run_discovery_with_state=run)
    assert result.artifacts.access_matrix[0].responses == {"unauth": 401, "user": 200, "admin": 403}
    assert result.artifacts.cross_role_diff[0].lower_privilege_label == "user"
