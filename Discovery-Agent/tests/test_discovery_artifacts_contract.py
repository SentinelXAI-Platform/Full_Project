"""Contract tests for phase-one Discovery artifacts and auth safety."""

from __future__ import annotations

from pydantic import ValidationError

from app.contracts import (
    AuthConfig, AuthSurfaceDiff, AuthValidationRecord, AuthenticationType,
    DiscoveryArtifacts, DiscoveryInput, ParameterRecord, default_discovery_input,
)


def test_auth_contract_has_only_safe_metadata() -> None:
    config = AuthConfig(
        target="https://app.example.test", auth_type=AuthenticationType.BEARER,
        header_names=["Authorization"], redacted_fingerprint="…c0de",
        run_authenticated_rescan=True,
    )
    dumped = config.model_dump(mode="json")
    assert dumped["redacted_fingerprint"] == "…c0de"
    assert "token" not in dumped and "headers" not in dumped and "cookies" not in dumped


def test_auth_contract_rejects_raw_secret_fields() -> None:
    with __import__("pytest").raises(ValidationError):
        AuthConfig.model_validate({
            "target": "https://app.example.test", "auth_type": "bearer",
            "header_names": ["Authorization"], "token": "secret-value",
        })


def test_discovery_input_remains_backward_compatible() -> None:
    original = default_discovery_input("https://app.example.test", consent=True)
    assert DiscoveryInput.model_validate(original.model_dump(mode="json")).auth_configs == []


def test_artifacts_can_represent_auth_only_surface_without_secret() -> None:
    artifacts = DiscoveryArtifacts(
        parameters=[ParameterRecord(parameter_id="param:q", name="q", source_methods=["wayback"])],
        auth_validations=[AuthValidationRecord(
            target="https://app.example.test", auth_type="cookie", redacted_fingerprint="…1234",
            validated=True,
        )],
        auth_surface_diffs=[AuthSurfaceDiff(
            target="https://app.example.test", auth_type="cookie", redacted_fingerprint="…1234",
            authenticated_parameters=[ParameterRecord(parameter_id="param:admin", name="admin")],
        )],
    )
    rendered = str(artifacts.model_dump(mode="json"))
    assert "secret" not in rendered.casefold()
