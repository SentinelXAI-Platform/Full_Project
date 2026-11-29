"""Discovery role contract (input + ``AssetInventory`` output).

Owner: Shaaban. The Discovery agent builds a sourced inventory of assets,
services and available context and hands it to Pentesting. Every observation
carries provenance (source, time, runner, tool version and evidence references)
and the difference between an observed fact and an assumption is explicit.
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from app.contracts.common import CommonInput, CommonOutput, RuntimeBinding
from app.contracts.enums import (
    ConfidenceLevel,
    CoverageStatus,
    EnvironmentKind,
    ObservationBasis,
    Reachability,
    RelationshipKind,
    TechnologyObservationType,
    VerificationStatus,
)


# ---------------------------------------------------------------------------
# Role-specific input
# ---------------------------------------------------------------------------


class AccessProfile(BaseModel):
    """An available identity / privilege set.

    Secret material stays outside the model: only a protected ``secret_ref``
    may be carried (contract: "Secret material stays outside model context").
    """

    model_config = ConfigDict(extra="forbid")

    id: str
    kind: str = "external-probe"
    authenticated: bool = False
    privileges: list[str] = Field(default_factory=list)
    secret_ref: str | None = None


class NetworkContext(BaseModel):
    model_config = ConfigDict(extra="forbid")

    runner_id: str
    source_network: str | None = None
    known_topology: list[str] = Field(default_factory=list)


class WebContext(BaseModel):
    """Runner/proxy/API context needed to interpret Web responses.

    Kept separate from :class:`NetworkContext` so the Web surface can be
    described without leaking session secrets (only protected references).
    """

    model_config = ConfigDict(extra="forbid")

    runner_origin: str | None = None
    base_path: str = "/"
    reverse_proxy: bool | None = None
    api_specs: list[str] = Field(default_factory=list)
    auth_flows: list[str] = Field(default_factory=list)


class DiscoveryLimits(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ports: list[int] | None = None
    protocols: list[str] = Field(default_factory=lambda: ["tcp"])
    methods: list[str] = Field(default_factory=list)
    scan_rate: float | None = None
    concurrency: int | None = None
    duration_seconds: float | None = None
    crawl_max_depth: int = Field(default=2, ge=0, le=5)
    crawl_max_pages: int = Field(default=50, ge=1, le=500)
    crawl_rate_per_second: float = Field(default=2.0, gt=0, le=20)
    graphql_introspection: bool = False


class AuthenticationType(str, Enum):
    """Kinds of operator-supplied authentication material.

    The actual cookie/token/header value is deliberately not a contract field.
    It remains in the in-memory runtime request context only.
    """

    COOKIE = "cookie"
    BEARER = "bearer"
    HEADER = "header"
    MULTIPLE = "multiple"


class AuthConfig(BaseModel):
    """Safe, persistable description of an authentication configuration.

    ``redacted_fingerprint`` may show only an operator-safe suffix such as
    ``…7f3a``. Header/cookie *names* are retained for reproducibility; their
    values are never accepted by this contract.
    """

    model_config = ConfigDict(extra="forbid")

    target: str
    auth_type: AuthenticationType
    protected_endpoint: str | None = None
    header_names: list[str] = Field(default_factory=list)
    cookie_names: list[str] = Field(default_factory=list)
    redacted_fingerprint: str | None = Field(default=None, max_length=32)
    run_authenticated_rescan: bool = False


class AuthSessionConfig(AuthConfig):
    """Safe per-role session metadata; values remain runtime-only."""

    label: str = Field(default="authenticated", min_length=1, max_length=80)
    privilege_rank: int = Field(default=1, ge=0, le=100)


class AuthValidationRecord(BaseModel):
    """Persistable authentication validation outcome without secret material."""

    model_config = ConfigDict(extra="forbid")

    target: str
    auth_type: AuthenticationType
    redacted_fingerprint: str | None = Field(default=None, max_length=32)
    validated: bool = False
    validated_at: datetime | None = None
    status_code: int | None = Field(default=None, ge=100, le=599)
    classification: str = "not_tested"
    session_expired: bool = False
    notes: list[str] = Field(default_factory=list)


class DiscoveryInput(BaseModel):
    """Discover from authorized seeds within declared limits."""

    model_config = ConfigDict(extra="forbid")

    common: CommonInput
    target_seeds: list[str] = Field(default_factory=list)
    discovery_limits: DiscoveryLimits = Field(default_factory=DiscoveryLimits)
    known_inventory_refs: list[str] = Field(default_factory=list)
    access_profiles: list[AccessProfile] = Field(default_factory=list)
    network_context: NetworkContext
    web_context: WebContext | None = None
    discovery_questions: list[str] = Field(default_factory=list)
    auth_configs: list[AuthConfig] = Field(default_factory=list)
    auth_sessions: list[AuthSessionConfig] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Role-specific output: AssetInventory
# ---------------------------------------------------------------------------


class Asset(BaseModel):
    model_config = ConfigDict(extra="forbid")

    asset_id: str
    identity: str
    addresses: list[str] = Field(default_factory=list)
    os: str | None = None
    os_basis: ObservationBasis | None = None
    evidence: list[str] = Field(default_factory=list)
    evidence_refs: list[str] = Field(default_factory=list)


class ServiceRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    service_id: str
    asset_id: str
    port: int
    transport: str = "tcp"
    name: str = "unknown"
    product: str | None = None
    version: str | None = None
    version_basis: ObservationBasis = ObservationBasis.BANNER
    authenticated: bool = False
    reachability: Reachability = Reachability.REACHABLE
    uncertainty: list[str] = Field(default_factory=list)
    evidence: list[str] = Field(default_factory=list)
    evidence_refs: list[str] = Field(default_factory=list)


class HostObservation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    asset_id: str
    category: str
    key: str
    value: str
    basis: ObservationBasis = ObservationBasis.CONFIGURATION
    evidence_refs: list[str] = Field(default_factory=list)


class RelationshipProposal(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: RelationshipKind = RelationshipKind.OBSERVED
    from_ref: str
    to_ref: str
    relation: str
    evidence_refs: list[str] = Field(default_factory=list)


class ObservationProvenance(BaseModel):
    model_config = ConfigDict(extra="forbid")

    observation_id: str
    source_tool: str
    tool_version: str = "1.0"
    runner_id: str
    identity: str = "external-probe"
    environment: EnvironmentKind
    observed_at: datetime
    command: str | None = None
    evidence_refs: list[str] = Field(default_factory=list)


class Uncertainty(BaseModel):
    model_config = ConfigDict(extra="forbid")

    subject: str
    detail: str
    evidence_refs: list[str] = Field(default_factory=list)


class UnassessedTarget(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target: str
    reason: str
    category: str = "unsupported"


class AssetInventory(BaseModel):
    model_config = ConfigDict(extra="forbid")

    assets: list[Asset] = Field(default_factory=list)
    services: list[ServiceRecord] = Field(default_factory=list)
    host_observations: list[HostObservation] = Field(default_factory=list)
    relationship_proposals: list[RelationshipProposal] = Field(default_factory=list)
    observation_provenance: list[ObservationProvenance] = Field(default_factory=list)
    uncertainties: list[Uncertainty] = Field(default_factory=list)
    unassessed_targets: list[UnassessedTarget] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Web surface extension (WEB EXTENSION 02)
# ---------------------------------------------------------------------------


class TechnologyRecord(BaseModel):
    """Normalised technology observation.

    The normaliser never promotes arbitrary metadata (country names, IPs,
    header directives, MIME types) to a version. HTML/JS/banner/header values
    are ``version_claimed``/``banner_observed`` and remain ``unverified``
    unless an independent check validated them.
    """

    model_config = ConfigDict(extra="forbid")

    name: str
    version: str | None = None
    observation_type: TechnologyObservationType = TechnologyObservationType.FINGERPRINT_OBSERVED
    verification_status: VerificationStatus = VerificationStatus.UNVERIFIED
    confidence: ConfidenceLevel = ConfidenceLevel.LOW
    basis: ObservationBasis = ObservationBasis.BANNER
    evidence: list[str] = Field(default_factory=list)
    source_url: str | None = None
    collection_method: str | None = None
    observed_at: datetime | None = None
    conflicting_versions: list[str] = Field(default_factory=list)
    evidence_refs: list[str] = Field(default_factory=list)


class FormRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: str = ""
    method: str = "GET"
    parameters: list[str] = Field(default_factory=list)


class EndpointRecord(BaseModel):
    """A route/template observed on the wire or declared by a spec.

    ``observed`` is ``True`` only when the endpoint was actually requested and
    answered. Routes declared by robots.txt/sitemap/OpenAPI but not requested
    are ``observed=False`` (spec-only) and are never inferred to be vulnerable.
    """

    model_config = ConfigDict(extra="forbid")

    endpoint_id: str
    application_id: str
    path: str
    method: str = "GET"
    body_shape: dict[str, Any] = Field(default_factory=dict)
    parameters: list[str] = Field(default_factory=list)
    forms: list[FormRecord] = Field(default_factory=list)
    api_operation: str | None = None
    observed: bool = True
    status: int | None = None
    classification: str = "unknown"
    collection_method: str | None = None
    source: str = "unknown"
    evidence: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    evidence_refs: list[str] = Field(default_factory=list)


class WebApplication(BaseModel):
    model_config = ConfigDict(extra="forbid")

    application_id: str
    origin: str
    identity: str | None = None
    title: str | None = None
    base_paths: list[str] = Field(default_factory=list)
    technologies: list[TechnologyRecord] = Field(default_factory=list)
    server: str | None = None
    waf: str | None = None
    evidence_refs: list[str] = Field(default_factory=list)


class WebObservationRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    application_id: str
    category: str
    key: str
    value: str
    basis: ObservationBasis = ObservationBasis.CONFIGURATION
    source_url: str | None = None
    collection_method: str | None = None
    evidence: list[str] = Field(default_factory=list)
    evidence_refs: list[str] = Field(default_factory=list)


class WebObservationProvenance(ObservationProvenance):
    """Provenance that also names the URL/path the observation came from."""

    source_url: str | None = None


class EvidenceRecord(BaseModel):
    """A traceable piece of evidence behind an asset/service/route observation."""

    model_config = ConfigDict(extra="forbid")

    evidence_id: str
    type: str
    source_tool: str
    target: str
    status: str | None = None
    snippet: str = ""
    observed_at: datetime | None = None
    confidence: ConfidenceLevel = ConfidenceLevel.UNKNOWN
    verification_status: VerificationStatus = VerificationStatus.UNVERIFIED
    limitations: list[str] = Field(default_factory=list)
    evidence_refs: list[str] = Field(default_factory=list)


class RouteCoverage(BaseModel):
    """Honest route-discovery coverage summary.

    ``coverage_status`` is never ``full`` merely because every configured
    candidate was attempted: access-control responses, CDN pages, missing
    authentication and tool failures force ``limited``/``partial``.
    """

    model_config = ConfigDict(extra="forbid")

    routes_attempted: int = 0
    routes_confirmed: int = 0
    routes_inaccessible: int = 0
    routes_failed: int = 0
    routes_untested: int = 0
    coverage_status: CoverageStatus = CoverageStatus.UNKNOWN
    coverage_limitations: list[str] = Field(default_factory=list)
    methods_executed: list[str] = Field(default_factory=list)
    methods_skipped: list[str] = Field(default_factory=list)


class AuthenticationCoverage(BaseModel):
    """What was and was not assessed regarding authenticated/role surfaces."""

    model_config = ConfigDict(extra="forbid")

    status: str = "not_assessed"
    profiles_supplied: int = 0
    authenticated_profiles: int = 0
    checks_completed: list[str] = Field(default_factory=list)
    checks_unverified: list[str] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)


class ParameterRecord(BaseModel):
    """A parameter name observed from live, JS, specification, or archive data."""

    model_config = ConfigDict(extra="forbid")

    parameter_id: str
    name: str
    locations: list[str] = Field(default_factory=list)
    endpoint_refs: list[str] = Field(default_factory=list)
    source_methods: list[str] = Field(default_factory=list)
    example_values: list[dict[str, str]] = Field(default_factory=list)
    auth_only: bool = False
    evidence_refs: list[str] = Field(default_factory=list)


class HistoricalURLRecord(BaseModel):
    """Historical URL metadata with bounded, redacted query-value examples."""

    model_config = ConfigDict(extra="forbid")

    url: str
    host: str
    path: str = "/"
    parameter_names: list[str] = Field(default_factory=list)
    parameter_values: dict[str, list[str]] = Field(default_factory=dict)
    source: str = "archive"
    first_seen_at: datetime | None = None
    last_seen_at: datetime | None = None
    live_status: str = "unknown"
    evidence_refs: list[str] = Field(default_factory=list)


class TakeoverCandidate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    hostname: str
    cname_target: str | None = None
    provider: str | None = None
    fingerprint: str | None = None
    status: str = "needs_validation"
    historical_only: bool = False
    evidence_refs: list[str] = Field(default_factory=list)


class AsnCorrelation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    asn: str
    organization: str | None = None
    prefixes: list[str] = Field(default_factory=list)
    addresses: list[str] = Field(default_factory=list)
    source: str = "unknown"
    evidence_refs: list[str] = Field(default_factory=list)


class ScopeAdjacentFinding(BaseModel):
    """An authenticated observation outside validated scope; never crawled."""

    model_config = ConfigDict(extra="forbid")

    url: str
    source: str
    reason: str
    evidence_refs: list[str] = Field(default_factory=list)


class AuthSurfaceDiff(BaseModel):
    """Surface observable only with a validated session, never raw auth data."""

    model_config = ConfigDict(extra="forbid")

    target: str
    auth_type: AuthenticationType
    redacted_fingerprint: str | None = Field(default=None, max_length=32)
    authenticated_endpoints: list[EndpointRecord] = Field(default_factory=list)
    authenticated_parameters: list[ParameterRecord] = Field(default_factory=list)
    authenticated_assets: list[str] = Field(default_factory=list)
    scope_adjacent_findings: list[ScopeAdjacentFinding] = Field(default_factory=list)
    session_expired: bool = False
    generated_at: datetime | None = None


class AccessMatrixRecord(BaseModel):
    """Read-only endpoint response comparison across auth roles."""

    model_config = ConfigDict(extra="forbid")

    endpoint: str
    method: str = "GET"
    parameters: list[str] = Field(default_factory=list)
    responses: dict[str, int | None] = Field(default_factory=dict)


class CrossRoleDiff(BaseModel):
    """Potential access-control discrepancy; a lead, never a confirmed finding."""

    model_config = ConfigDict(extra="forbid")

    endpoint: str
    method: str = "GET"
    lower_privilege_label: str
    higher_privilege_label: str
    lower_privilege_status: int | None = None
    higher_privilege_status: int | None = None
    reason: str = "role_response_difference"


class StreamingEndpointRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    url: str
    protocol: str
    source: str
    authenticated_surface: bool = False
    handshake_auth: str | None = None


class DiscoveryArtifacts(BaseModel):
    """Machine-readable artifact index used by persistence, export, and handoff."""

    model_config = ConfigDict(extra="forbid")

    targets: list[str] = Field(default_factory=list)
    historical_urls: list[HistoricalURLRecord] = Field(default_factory=list)
    parameters: list[ParameterRecord] = Field(default_factory=list)
    takeover_candidates: list[TakeoverCandidate] = Field(default_factory=list)
    asn_correlations: list[AsnCorrelation] = Field(default_factory=list)
    auth_validations: list[AuthValidationRecord] = Field(default_factory=list)
    auth_surface_diffs: list[AuthSurfaceDiff] = Field(default_factory=list)
    access_matrix: list[AccessMatrixRecord] = Field(default_factory=list)
    cross_role_diff: list[CrossRoleDiff] = Field(default_factory=list)
    streaming_endpoints: list[StreamingEndpointRecord] = Field(default_factory=list)


class WebAssetInventory(BaseModel):
    model_config = ConfigDict(extra="forbid")

    applications: list[WebApplication] = Field(default_factory=list)
    endpoints: list[EndpointRecord] = Field(default_factory=list)
    web_observations: list[WebObservationRecord] = Field(default_factory=list)
    evidence: list[EvidenceRecord] = Field(default_factory=list)
    route_coverage: RouteCoverage = Field(default_factory=RouteCoverage)
    authentication_coverage: AuthenticationCoverage = Field(default_factory=AuthenticationCoverage)
    relationship_proposals: list[RelationshipProposal] = Field(default_factory=list)
    observation_provenance: list[WebObservationProvenance] = Field(default_factory=list)
    uncertainties: list[Uncertainty] = Field(default_factory=list)
    unassessed_targets: list[UnassessedTarget] = Field(default_factory=list)


class DiscoveryResult(BaseModel):
    """Stored discovery result = runtime binding + common output + inventory."""

    model_config = ConfigDict(extra="forbid")

    runtime: RuntimeBinding
    output: CommonOutput
    inventory: AssetInventory
    web_inventory: WebAssetInventory | None = None
    artifacts: DiscoveryArtifacts = Field(default_factory=DiscoveryArtifacts)
