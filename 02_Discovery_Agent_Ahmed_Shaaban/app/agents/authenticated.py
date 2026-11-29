"""Authenticated Discovery orchestration with ephemeral credential handling."""

from __future__ import annotations

from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse

from app.contracts.discovery import (
    AccessMatrixRecord,
    AuthConfig,
    AuthSessionConfig,
    AuthSurfaceDiff,
    AuthValidationRecord,
    CrossRoleDiff,
    DiscoveryInput,
    DiscoveryResult,
    ParameterRecord,
)
from app.net.http import request_with_retries
from app.runtime_auth import clear, get, register, using


def _looks_like_login(location: str | None, body: str) -> bool:
    text = f"{location or ''} {body[:400]}".lower()
    return any(marker in text for marker in ("/login", "signin", "sign-in", "name=\"password", "type=\"password"))


def validate_session(
    *, scan_id: str, target: str, config: AuthConfig, headers: dict[str, str]
) -> AuthValidationRecord:
    """Validate a runtime-only session against a declared protected route."""
    endpoint = config.protected_endpoint or "/"
    protected_url = urljoin(target.rstrip("/") + "/", endpoint.lstrip("/"))
    register(scan_id, headers)
    try:
        with using(scan_id):
            response = request_with_retries(protected_url, method="GET", retries=0, follow_redirects=False)
        is_login = _looks_like_login(response.headers.get("location"), response.text)
        valid = bool(response.status_code and 200 <= response.status_code < 300 and response.body and not is_login)
        if valid:
            classification = "valid"
        elif response.status_code == 401 or (response.status_code and 300 <= response.status_code < 400 and is_login):
            classification = "invalid"
        else:
            classification = "inconclusive"
        session = get(scan_id)
        return AuthValidationRecord(
            target=config.target,
            auth_type=config.auth_type,
            redacted_fingerprint=config.redacted_fingerprint,
            validated=valid,
            validated_at=datetime.now(timezone.utc),
            status_code=response.status_code,
            classification=classification,
            session_expired=bool(
                (session and session.expired)
                or response.status_code == 401
                or (response.status_code and 300 <= response.status_code < 400 and is_login)
            ),
            notes=[] if valid else ["Session was not accepted for authenticated discovery."],
        )
    finally:
        clear(scan_id)


def _endpoint_keys(result: DiscoveryResult) -> set[tuple[str, str]]:
    if not result.web_inventory:
        return set()
    return {(item.method, item.path) for item in result.web_inventory.endpoints}


def _parameters_only_in(authenticated: DiscoveryResult, unauthenticated: DiscoveryResult) -> list[ParameterRecord]:
    before = {item.name for item in unauthenticated.artifacts.parameters}
    return [item.model_copy(update={"auth_only": True}) for item in authenticated.artifacts.parameters if item.name not in before]


def run_authenticated_discovery(
    inp: DiscoveryInput,
    *,
    profile: str,
    auth_config: AuthConfig,
    runtime_headers: dict[str, str],
    run_discovery_with_state,
    progress_callback=None,
    tool_result_callback=None,
) -> tuple[DiscoveryResult, DiscoveryResult, AuthValidationRecord]:
    """Always collect unauthenticated first, then a validated authenticated pass.

    ``runtime_headers`` is intentionally not placed into a Pydantic model,
    state export, callback payload, report, or database record.
    """
    unauthenticated, _ = run_discovery_with_state(
        inp, profile=profile, progress_callback=progress_callback, tool_result_callback=tool_result_callback
    )
    validation_scan_id = f"{inp.common.run_id}:auth-validation"
    validation = validate_session(
        scan_id=validation_scan_id,
        target=inp.target_seeds[0],
        config=auth_config,
        headers=runtime_headers,
    )
    if not validation.validated:
        result = unauthenticated.model_copy(
            update={"artifacts": unauthenticated.artifacts.model_copy(update={"auth_validations": [validation]})}
        )
        return unauthenticated, result, validation

    auth_scan_id = f"{inp.common.run_id}:authenticated"
    register(auth_scan_id, runtime_headers)
    try:
        auth_input = inp.model_copy(update={"common": inp.common.model_copy(update={"run_id": auth_scan_id})})
        authenticated, _ = run_discovery_with_state(
            auth_input, profile=profile, progress_callback=progress_callback, tool_result_callback=tool_result_callback
        )
        session = get(auth_scan_id)
        before = _endpoint_keys(unauthenticated)
        auth_only = [
            endpoint for endpoint in (authenticated.web_inventory.endpoints if authenticated.web_inventory else [])
            if (endpoint.method, endpoint.path) not in before
        ]
        diff = AuthSurfaceDiff(
            target=auth_config.target,
            auth_type=auth_config.auth_type,
            redacted_fingerprint=auth_config.redacted_fingerprint,
            authenticated_endpoints=auth_only,
            authenticated_parameters=_parameters_only_in(authenticated, unauthenticated),
            authenticated_assets=[asset.identity for asset in authenticated.inventory.assets if asset.identity not in {a.identity for a in unauthenticated.inventory.assets}],
            session_expired=bool(session and session.expired),
            generated_at=datetime.now(timezone.utc),
        )
        artifacts = authenticated.artifacts.model_copy(
            update={"auth_validations": [validation], "auth_surface_diffs": [diff]}
        )
        return unauthenticated, authenticated.model_copy(update={"artifacts": artifacts}), validation
    finally:
        clear(auth_scan_id)


def run_multi_role_authenticated_discovery(
    inp: DiscoveryInput,
    *,
    profile: str,
    sessions: list[tuple[AuthSessionConfig, dict[str, str]]],
    run_discovery_with_state,
    progress_callback=None,
    tool_result_callback=None,
) -> tuple[DiscoveryResult, DiscoveryResult, list[AuthValidationRecord]]:
    """Run one anonymous baseline then each validated session independently.

    Secret mappings are accepted only in this call frame and registered per
    scan; labels/fingerprints are the only session identity persisted.
    """
    baseline, _ = run_discovery_with_state(inp, profile=profile, progress_callback=progress_callback, tool_result_callback=tool_result_callback)
    role_results: dict[str, DiscoveryResult] = {"unauth": baseline}
    validations: list[AuthValidationRecord] = []
    diffs: list[AuthSurfaceDiff] = []
    for index, (config, headers) in enumerate(sessions):
        label = config.label or f"session-{index + 1}"
        validation_id = f"{inp.common.run_id}:auth-validation:{index}"
        validation = validate_session(scan_id=validation_id, target=inp.target_seeds[0], config=config, headers=headers)
        validations.append(validation)
        if not validation.validated:
            continue
        scan_id = f"{inp.common.run_id}:auth:{index}"
        register(scan_id, headers)
        try:
            auth_input = inp.model_copy(update={"common": inp.common.model_copy(update={"run_id": scan_id})})
            current, _ = run_discovery_with_state(auth_input, profile=profile, progress_callback=progress_callback, tool_result_callback=tool_result_callback)
            session = get(scan_id)
            role_results[label] = current
            baseline_keys = _endpoint_keys(baseline)
            diffs.append(AuthSurfaceDiff(target=config.target, auth_type=config.auth_type, redacted_fingerprint=config.redacted_fingerprint, authenticated_endpoints=[endpoint for endpoint in (current.web_inventory.endpoints if current.web_inventory else []) if (endpoint.method, endpoint.path) not in baseline_keys], authenticated_parameters=_parameters_only_in(current, baseline), authenticated_assets=[asset.identity for asset in current.inventory.assets if asset.identity not in {a.identity for a in baseline.inventory.assets}], session_expired=bool(session and session.expired), generated_at=datetime.now(timezone.utc)))
        finally:
            clear(scan_id)
    statuses: dict[tuple[str, str], dict[str, int | None]] = {}
    params: dict[tuple[str, str], list[str]] = {}
    for label, result in role_results.items():
        for endpoint in (result.web_inventory.endpoints if result.web_inventory else []):
            key = (endpoint.path, endpoint.method)
            statuses.setdefault(key, {})[label] = endpoint.status
            params.setdefault(key, endpoint.parameters)
    matrix = [AccessMatrixRecord(endpoint=path, method=method, parameters=params[key], responses={label: statuses[key].get(label) for label in ["unauth", *[cfg.label for cfg, _ in sessions]]}) for key, (path, method) in [(key, key) for key in sorted(statuses)]]
    ranks = {"unauth": 0, **{config.label: config.privilege_rank for config, _ in sessions}}
    cross: list[CrossRoleDiff] = []
    for item in matrix:
        for lower, lower_status in item.responses.items():
            for higher, higher_status in item.responses.items():
                if ranks.get(lower, 0) < ranks.get(higher, 0) and lower_status is not None and 200 <= lower_status < 300 and higher_status in {401, 403}:
                    cross.append(CrossRoleDiff(endpoint=item.endpoint, method=item.method, lower_privilege_label=lower, higher_privilege_label=higher, lower_privilege_status=lower_status, higher_privilege_status=higher_status, reason="lower_privilege_reachable_higher_privilege_restricted"))
    final = next(reversed(role_results.values()))
    artifacts = final.artifacts.model_copy(update={"auth_validations": validations, "auth_surface_diffs": diffs, "access_matrix": matrix, "cross_role_diff": cross})
    return baseline, final.model_copy(update={"artifacts": artifacts}), validations
