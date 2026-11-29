"""Patch role contracts; separate artifacts, not additions to agent-result v1."""
from datetime import datetime
from typing import Literal
from uuid import UUID
from pydantic import BaseModel, ConfigDict, Field, model_validator, StrictStr, StrictInt, StrictBool
from .integrity import snapshot_digest

class Record(BaseModel):
    model_config = ConfigDict(extra='forbid', frozen=True, hide_input_in_errors=True)

class Binding(Record):
    workspace_id: UUID
    run_id: UUID
    task_id: UUID
    target_id: UUID
    environment_id: UUID
    environment_kind: Literal['REAL', 'TWIN']
    scope_ref: UUID

class Finding(Record):
    finding_id: UUID
    asset_id: UUID
    confirmed: bool
    root_cause: str = Field(min_length=1)
    evidence_refs: tuple[UUID, ...] = ()
    cve_ids: tuple[str, ...] = ()

class Snapshot(Record):
    resource: str = Field(min_length=1)
    revision: str = Field(min_length=1)
    digest: str = Field(pattern=r'^[a-f0-9]{64}$')
    observed_at: datetime
    values: dict[str, StrictStr | StrictInt | StrictBool | list[StrictStr]]
    owned_fields: tuple[str, ...]

class Change(Record):
    field: str = Field(min_length=1)
    before: StrictStr | StrictInt | StrictBool | list[StrictStr]
    after: StrictStr | StrictInt | StrictBool | list[StrictStr]

class Capability(Record):
    capability_id: str
    version: str
    family: str = Field(min_length=1, max_length=40, pattern=r'^[A-Z][A-Z0-9_]*$')
    allowed_fields: tuple[str, ...]
    reviewed: bool = False
    supports_rollback: bool = False

class Check(Record):
    check_id: UUID
    kind: Literal['SECURITY', 'VARIATION', 'FUNCTIONAL', 'COMPATIBILITY']
    description: str = Field(min_length=1)
    expectation: str = Field(min_length=1)
    source_ref: UUID

class Feedback(Record):
    proposal_digest: str = Field(pattern=r'^[a-f0-9]{64}$')
    binding: Binding
    tested_state_digest: str = Field(pattern=r'^[a-f0-9]{64}$')
    # SHA-256 of the observed post-change typed state.
    independent_expectations: bool
    results: dict[UUID, Literal['PASS', 'FAIL', 'INCONCLUSIVE']]
    evidence_refs: tuple[UUID, ...]
    summary: str
    verified_at: datetime
    verification_environment_id: UUID
    verification_environment_kind: Literal['REAL', 'TWIN']
    controls_passed: bool = False

    @model_validator(mode='after')
    def valid_times(self):
        if self.verified_at.tzinfo is None:
            raise ValueError('verification timestamp must include timezone')
        return self


class ResearchQuery(Record):
    """Public product identifiers only; target addresses and credentials never leave the workspace."""
    domain: str = Field(default='NETWORK', min_length=1, max_length=40, pattern=r'^[A-Z][A-Z0-9_]*$')
    cve_ids: tuple[str, ...] = ()
    vendor: str | None = Field(default=None, max_length=80)
    product: str | None = Field(default=None, max_length=80)
    version: str | None = Field(default=None, max_length=80)
    cpe_name: str | None = Field(default=None, max_length=240)
    ecosystem: str | None = Field(default=None, max_length=80)
    package_name: str | None = Field(default=None, max_length=160)
    keywords: tuple[str, ...] = ()

    @model_validator(mode='after')
    def valid_query(self):
        import re
        if len(self.cve_ids) > 5 or any(not re.fullmatch(r'CVE-\d{4}-\d{4,}', c, re.I) for c in self.cve_ids):
            raise ValueError('up to five valid CVE IDs required')
        if len(self.keywords) > 3 or any(not k.strip() or len(k) > 60 for k in self.keywords):
            raise ValueError('up to three bounded keywords required')
        if bool(self.ecosystem) != bool(self.package_name) or (self.ecosystem and not self.version):
            raise ValueError('OSV search requires ecosystem, package name and version')
        if self.cpe_name and (not self.cpe_name.startswith('cpe:2.3:') or len(self.cpe_name.split(':')) != 13):
            raise ValueError('CPE name must be a complete CPE 2.3 identifier')
        return self


class ResearchSource(Record):
    source_id: str = Field(pattern=r'^[a-f0-9]{64}$')
    provider: str
    url: str
    title: str = Field(min_length=1, max_length=240)
    excerpt: str = Field(min_length=1, max_length=2400)
    relevance: Literal['IDENTIFIER_MATCH', 'SEARCH_CANDIDATE', 'GENERAL_GUIDANCE']
    cve_id: str | None = None
    published_at: str | None = None
    modified_at: str | None = None
    retrieved_at: datetime
    advisory_urls: tuple[str, ...] = ()


class ResearchBundle(Record):
    binding: Binding
    query: ResearchQuery
    sources: tuple[ResearchSource, ...] = ()
    gaps: tuple[str, ...] = ()
    retrieved_at: datetime

    @model_validator(mode='after')
    def valid_bundle(self):
        if self.retrieved_at.tzinfo is None or any(s.retrieved_at.tzinfo is None for s in self.sources):
            raise ValueError('research timestamps must include timezone')
        if len(self.sources) > 12 or len({s.source_id for s in self.sources}) != len(self.sources):
            raise ValueError('research sources are duplicated or exceed budget')
        return self

class PatchInput(Record):
    schema_version: Literal['sx-patch/1.0', 'sx-patch/1.1'] = 'sx-patch/1.1'
    binding: Binding
    objective: str = Field(min_length=1)
    selected_stages: tuple[str, ...]
    finding: Finding
    snapshot: Snapshot | None
    normal_use_rules: tuple[str, ...] = ()
    checks: tuple[Check, ...] = ()
    capabilities: tuple[Capability, ...] = ()
    available_evidence_refs: tuple[UUID, ...] = ()
    repair_guidance: tuple[str, ...] = ()
    recovery_constraints: tuple[str, ...] = ()
    authorization_expires_at: datetime
    evidence_fresh_after: datetime
    context_refs: tuple[UUID, ...] = ()
    research_source_refs: tuple[UUID, ...] = ()
    research_query: ResearchQuery = Field(default_factory=ResearchQuery)
    research_mode: Literal['OFF', 'OPTIONAL', 'REQUIRED'] = 'OFF'
    verification_environment_id: UUID | None = None
    verification_environment_kind: Literal['REAL', 'TWIN'] = 'TWIN'
    max_duration_seconds: int = Field(default=120, ge=1, le=3600)
    max_verifications: int = Field(default=3, ge=0, le=5)
    max_attempts: int = Field(default=3, ge=1, le=5)
    verification_requested: bool = True
    verification_environment_ready: bool = False

    @model_validator(mode='after')
    def aware_times(self):
        times = [self.authorization_expires_at, self.evidence_fresh_after]
        if self.schema_version == 'sx-patch/1.0' and self.research_mode != 'OFF':
            raise ValueError('live research requires sx-patch/1.1')
        if self.snapshot:
            times.append(self.snapshot.observed_at)
        if any(t.tzinfo is None for t in times):
            raise ValueError('timestamps must include timezone')
        if len({c.check_id for c in self.checks}) != len(self.checks):
            raise ValueError('duplicate check IDs')
        if len(set(self.selected_stages)) != len(self.selected_stages):
            raise ValueError('duplicate stages')
        if len({(c.capability_id, c.version) for c in self.capabilities}) != len(self.capabilities):
            raise ValueError('duplicate capabilities')
        if not {c.upper() for c in self.research_query.cve_ids} <= {c.upper() for c in self.finding.cve_ids}:
            raise ValueError('research CVEs must belong to the confirmed finding')
        if self.snapshot:
            if self.snapshot.digest != snapshot_digest(self.snapshot.resource, self.snapshot.revision, self.snapshot.values):
                raise ValueError('snapshot digest mismatch')
            if not set(self.snapshot.owned_fields) <= set(self.snapshot.values):
                raise ValueError('owned fields must exist in snapshot')
        return self

class Draft(Record):
    family: str = Field(min_length=1, max_length=40, pattern=r'^[A-Z][A-Z0-9_]*$')
    capability_id: str | None = None
    capability_version: str | None = None
    changes: tuple[Change, ...] = ()
    rationale: str = Field(min_length=1)
    alternatives: tuple[str, ...] = ()
    limits: tuple[str, ...] = ()
    guidance: tuple[str, ...] = ()
    research_source_ids: tuple[str, ...] = ()

class Proposal(Record):
    proposal_id: UUID
    proposal_version: int
    binding: Binding
    finding_id: UUID
    asset_id: UUID
    base_state_digest: str
    source_revision: str
    resource: str
    application_plan: tuple[str, ...]
    rollback_plan: tuple[str, ...]
    draft: Draft
    checks: tuple[Check, ...]
    rollback_changes: tuple[Change, ...]
    recovery_constraints: tuple[str, ...]
    approval_requirement: Literal['EXACT_REAL_APPROVAL_REQUIRED', 'TWIN_POLICY_REQUIRED', 'NOT_APPLICABLE']
    proposal_digest: str = Field(pattern=r'^[a-f0-9]{64}$')

class PatchResult(Record):
    status: Literal['DONE', 'MORE_WORK', 'BLOCKED', 'NEEDS_REVIEW', 'FAILED']
    required_gate: Literal['INPUT', 'AUTHORIZATION', 'APPROVAL', 'REVIEW'] | None = None
    reason: str
    proposals: tuple[Proposal, ...] = ()
    verification_results: tuple[Feedback, ...] = ()
    research: ResearchBundle | None = None
    coverage_gaps: tuple[str, ...] = ()
    next_objective: str | None = None


class ModelCallRecord(Record):
    model_call_id: UUID
    planner: str
    input_digest: str
    output_digest: str | None = None
    latency_ms: int
    outcome: Literal['ACCEPTED', 'REJECTED']


class AgentResultEnvelope(Record):
    """A04's strict shape within the shared agentic-v1 handoff contract."""
    schema_version: Literal['agentic-v1']
    workspace_id: UUID
    run_id: UUID
    environment_id: UUID
    agent_id: Literal['A04']
    model_call_id: UUID
    status: Literal['DONE', 'MORE_WORK', 'BLOCKED', 'NEEDS_REVIEW', 'FAILED']
    artifact_refs: tuple[UUID, ...] = Field(max_length=100)
    proposed_actions: tuple[dict, ...] = Field(max_length=12)
    evidence_refs: tuple[UUID, ...] = Field(max_length=100)
    assumptions: tuple[str, ...] = Field(max_length=100)
    coverage_gaps: tuple[str, ...] = Field(max_length=100)
    required_gate: Literal['INPUT', 'AUTHORIZATION', 'APPROVAL', 'REVIEW'] | None
    concise_rationale: str = Field(max_length=1200)
    next_objective: str | None = Field(max_length=2048)

    @model_validator(mode='after')
    def unique_refs(self):
        if len(set(self.artifact_refs)) != len(self.artifact_refs) or len(set(self.evidence_refs)) != len(self.evidence_refs):
            raise ValueError('duplicate handoff references')
        return self


class ExecutionReport(Record):
    """Persisted role artifacts plus the unchanged common agent-result envelope."""
    agent_result: dict
    result_ref: UUID
    decision_request_ref: UUID
    patch_result: PatchResult


class PatchDecisionRequest(Record):
    """UI/Orchestrator choice; its stored ID is assigned by the artifact service."""
    schema_version: Literal['sx-patch-decision/1.0'] = 'sx-patch-decision/1.0'
    binding: Binding
    selected_stages: tuple[str, ...]
    result_ref: UUID
    proposal_ref: UUID | None = None
    proposal_digest: str | None = Field(default=None, pattern=r'^[a-f0-9]{64}$')
    question: str
    options: tuple[Literal['REPORT_ONLY', 'APPLY_TWIN', 'APPLY_REAL'], ...]

    @model_validator(mode='after')
    def valid_options(self):
        if not self.options or self.options[0] != 'REPORT_ONLY' or len(set(self.options)) != len(self.options):
            raise ValueError('report-only must always be available')
        if (self.proposal_ref is None) != (self.proposal_digest is None):
            raise ValueError('proposal reference and digest must be paired')
        if len(self.options) > 1:
            expected = 'APPLY_REAL' if self.binding.environment_kind == 'REAL' else 'APPLY_TWIN'
            if (self.options != ('REPORT_ONLY', expected) or self.proposal_ref is None
                or 'PATCH_APPLY' not in self.selected_stages):
                raise ValueError('application option must match the bound environment and proposal')
        return self


class PatchSelection(Record):
    decision_request_ref: UUID
    option: Literal['REPORT_ONLY', 'APPLY_TWIN', 'APPLY_REAL']
    idempotency_key: UUID
    approval_ref: UUID | None = None


class ExactApproval(Record):
    approval_ref: UUID
    binding: Binding
    proposal_digest: str = Field(pattern=r'^[a-f0-9]{64}$')
    approved_option: Literal['APPLY_REAL']
    expires_at: datetime


class ApplicationLease(Record):
    """Returned only by an authoritative, atomic authorization and claim service."""
    lease_id: UUID
    binding: Binding
    proposal_digest: str = Field(pattern=r'^[a-f0-9]{64}$')
    current_snapshot: Snapshot
    approval: ExactApproval | None = None
    twin_policy_authorized: bool = False


class ApplicationReceipt(Record):
    binding: Binding
    proposal_digest: str = Field(pattern=r'^[a-f0-9]{64}$')
    outcome: Literal['APPLIED', 'FAILED', 'UNKNOWN']
    observed_values: dict[str, StrictStr | StrictInt | StrictBool | list[StrictStr]] | None = None
    observed_revision: str | None = None
    observed_at: datetime
    evidence_refs: tuple[UUID, ...] = ()
    summary: str = Field(min_length=1)


class ApplicationOutcome(Record):
    schema_version: Literal['sx-patch-application/1.0'] = 'sx-patch-application/1.0'
    decision_request_ref: UUID
    option: Literal['REPORT_ONLY', 'APPLY_TWIN', 'APPLY_REAL']
    status: Literal['REPORT_READY', 'APPLIED', 'FAILED', 'RECONCILE_REQUIRED']
    proposal_ref: UUID | None = None
    proposal_digest: str | None = None
    recommendation_ref: UUID | None = None
    receipt: ApplicationReceipt | None = None
    retest_required: bool = False
    message: str


class PatchRecommendation(Record):
    schema_version: Literal['sx-patch-recommendation/1.0'] = 'sx-patch-recommendation/1.0'
    binding: Binding
    decision_request_ref: UUID
    result_ref: UUID
    proposal_ref: UUID | None = None
    finding_id: UUID | None = None
    status: Literal['READY', 'INCOMPLETE']
    rationale: str
    recommended_changes: tuple[Change, ...] = ()
    alternatives: tuple[str, ...] = ()
    limits: tuple[str, ...] = ()
    verification_evidence_refs: tuple[UUID, ...] = ()
    coverage_gaps: tuple[str, ...] = ()
