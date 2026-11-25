from __future__ import annotations

from app.agents.authenticated import validate_session
from app.contracts.discovery import AuthConfig, AuthenticationType
from app.net.http import HttpResult
from app.safety.redaction import redact_mapping
from app.tools.base import ToolResult
from app.tools.domain_discovery_tool import _parameter_names_only


def _assert_canary_absent(canary: str, *values: object) -> None:
    """Equivalent to a grep over every serialised output boundary in this test."""
    for value in values:
        assert canary not in repr(value)


def test_redaction_removes_auth_values_from_every_artifact_boundary() -> None:
    secret = "super-secret-token-1234"
    payload = ToolResult(
        tool="test",
        status="ok",
        data={"headers": {"Authorization": f"Bearer {secret}"}, "nested": {"api_key": secret}},
        evidence=[{"raw": {"Cookie": f"sid={secret}"}}],
        command=f"Authorization: Bearer {secret}",
    ).to_dict()
    assert secret not in repr(payload)
    assert payload["data"]["headers"]["Authorization"] == "[REDACTED]"
    assert redact_mapping({"access_token": secret})["access_token"] == "[REDACTED]"


def test_auth_validation_accepts_contentful_2xx_and_never_keeps_headers(monkeypatch) -> None:
    response = HttpResult(url="https://example.test/account", status_code=200, body=b"account page")
    monkeypatch.setattr("app.agents.authenticated.request_with_retries", lambda *args, **kwargs: response)
    config = AuthConfig(
        target="https://example.test", auth_type=AuthenticationType.BEARER,
        protected_endpoint="/account", redacted_fingerprint="…1234",
    )
    record = validate_session(
        scan_id="test-auth", target="https://example.test", config=config,
        headers={"Authorization": "Bearer super-secret-token-1234"},
    )
    assert record.validated is True
    assert record.classification == "valid"
    assert "super-secret-token-1234" not in record.model_dump_json()


def test_auth_validation_rejects_login_redirect(monkeypatch) -> None:
    response = HttpResult(url="https://example.test/account", status_code=302, headers={"location": "/login"})
    monkeypatch.setattr("app.agents.authenticated.request_with_retries", lambda *args, **kwargs: response)
    config = AuthConfig(target="https://example.test", auth_type=AuthenticationType.COOKIE)
    record = validate_session(scan_id="test-redirect", target="https://example.test", config=config, headers={"Cookie": "sid=secret"})
    assert record.validated is False
    assert record.classification == "invalid"


def test_auth_validation_marks_401_session_expired(monkeypatch) -> None:
    response = HttpResult(url="https://example.test/account", status_code=401)
    monkeypatch.setattr("app.agents.authenticated.request_with_retries", lambda *args, **kwargs: response)
    config = AuthConfig(target="https://example.test", auth_type=AuthenticationType.BEARER)
    record = validate_session(scan_id="test-401", target="https://example.test", config=config, headers={"Authorization": "Bearer secret"})
    assert record.validated is False
    assert record.classification == "invalid"
    assert record.session_expired is True


def test_historical_url_drops_query_values() -> None:
    sanitized = _parameter_names_only("https://example.test/old?id=42&token=not-safe")
    assert "42" not in sanitized
    assert "not-safe" not in sanitized
    assert "id=" in sanitized and "token=" in sanitized


def test_session_expiry_guard_pauses_without_unauthenticated_fallback(monkeypatch) -> None:
    """A 401 mid-run stops future tools; it never restarts unauthenticated."""
    from dataclasses import replace
    from types import SimpleNamespace

    from app.agents import nodes
    from app.agents.state import new_state
    from app.runtime_auth import clear, observe_response, register

    calls: list[str] = []

    def expires(_ctx):
        calls.append("expires")
        observe_response(401, None)
        return ToolResult(tool="expires", status="partial", summary="401 received")

    def must_not_run(_ctx):
        calls.append("must_not_run")
        return ToolResult(tool="must_not_run", status="ok")

    specs = {
        "expires": SimpleNamespace(function=expires, capability="first"),
        "must_not_run": SimpleNamespace(function=must_not_run, capability="second"),
    }
    monkeypatch.setattr(nodes, "get_spec", lambda name: specs[name])
    monkeypatch.setattr(nodes, "is_available", lambda *_args: True)
    monkeypatch.setattr(nodes, "alternatives", lambda *_args, **_kwargs: [])
    monkeypatch.setattr(nodes, "settings", replace(nodes.settings, tool_parallelism=1))
    state = new_state("https://example.test", True, scan_id="expiry-guard")
    state["tool_plan"] = ["expires", "must_not_run"]
    register("expiry-guard", {"Authorization": "Bearer canary"})
    try:
        update = nodes.collect_node(state)
    finally:
        clear("expiry-guard")
    assert update["auth_session_expired"] is True
    assert update["auth_session_expiry_reason"] == "401"
    assert calls == ["expires"]


def test_authenticated_diff_keeps_only_new_parameter_names() -> None:
    from types import SimpleNamespace

    from app.agents.authenticated import _parameters_only_in
    from app.contracts.discovery import DiscoveryArtifacts, ParameterRecord

    unauthenticated = SimpleNamespace(
        artifacts=DiscoveryArtifacts(parameters=[ParameterRecord(parameter_id="param:public", name="public")])
    )
    authenticated = SimpleNamespace(
        artifacts=DiscoveryArtifacts(parameters=[
            ParameterRecord(parameter_id="param:public", name="public"),
            ParameterRecord(parameter_id="param:account_id", name="account_id"),
        ])
    )
    diff = _parameters_only_in(authenticated, unauthenticated)
    assert [item.name for item in diff] == ["account_id"]
    assert diff[0].auth_only is True


def test_canary_never_crosses_tool_contract_or_log_boundaries(caplog) -> None:
    """Raw auth values must never reach a tool contract, report payload, or log line."""
    import logging

    canary = "CANARY-RAW-COOKIE-TOKEN-9f3a"
    payload = ToolResult(
        tool="canary",
        status="ok",
        data={"headers": {"Authorization": f"Bearer {canary}"}, "cookie": f"sid={canary}"},
        evidence=[{"raw": {"access_token": canary}}],
        command=f"Cookie: sid={canary}",
    ).to_dict()
    logging.getLogger("sentinelx.test").warning("artifact=%s", payload)
    from app.reporting.json_report import build_json_report

    report = build_json_report(
        {
            "target": "https://example.test",
            "status": "completed",
            "consent": True,
            "executed": ["canary"],
            "results": {"canary": payload},
            # Simulate a newly-added report field that accidentally contains
            # auth material. The report export boundary must still mask it.
            "events": [{"Authorization": f"Bearer {canary}"}],
        }
    )
    logging.getLogger("sentinelx.test").warning("report=%s", report)
    _assert_canary_absent(canary, payload, report, caplog.text)
